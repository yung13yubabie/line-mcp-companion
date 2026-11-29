package tw.linemcp.app

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONObject

private fun JSONObject.matchesDraft(pick: ForwardDraftSelection): Boolean = matchesForwardDraft(
    pick, ForwardDraftSelection(getString("sourceChatId"), getString("sourceMessageId"), getString("destinationChatId")),
    getString("id"), getString("status"), getString("format"), getBoolean("nativeForward"),
)

private fun draftError(e: Exception): String = when ((e as? ControlError)?.code) {
    "forward_draft_unavailable" -> "訊息或聊天目前無法用於轉傳草稿。請檢查本機允許名單和封鎖設定。"
    "forward_draft_limit" -> "本機轉傳草稿已達上限。"
    else -> "未能確認本機草稿狀態，請再試一次。"
}

@Composable
internal fun LocalForwardDraftDialog(client: ControlClient, sourceChatId: String, sourceMessageId: String, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var choices by remember { mutableStateOf<List<ForwardDestination>?>(null) }
    var more by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var selected by remember { mutableStateOf<ForwardDestination?>(null) }
    var draftId by remember { mutableStateOf<String?>(null) }
    var reviewText by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var discardError by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableIntStateOf(0) }
    var reread by remember { mutableIntStateOf(0) }
    LaunchedEffect(client, sourceChatId, reload) {
        error = null
        try {
            val result = client.forwardDestinations(sourceChatId)
            val rows = result.getJSONArray("choices")
            require(rows.length() <= 200)
            choices = (0 until rows.length()).map { rows.getJSONObject(it).let { row ->
                ForwardDestination(row.getString("id"), row.getString("name").take(240))
            } }.filter { isForwardChatId(it.id) && it.id != sourceChatId }.distinctBy { it.id }
            more = result.getBoolean("more")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            error = draftError(e)
        }
    }

    // Store no saved-instance copy of the text. Recheck while the review is open, and clear it
    // after an unavailable or unreadable response rather than retaining an unverified preview.
    LaunchedEffect(client, draftId, selected, reread, busy) {
        val id = draftId ?: return@LaunchedEffect
        val target = selected ?: return@LaunchedEffect
        if (busy) return@LaunchedEffect
        val pick = ForwardDraftSelection(sourceChatId, sourceMessageId, target.id)
        while (true) {
            try {
                val result = client.reviewForwardDraft(id)
                require(result.getString("id") == id && result.matchesDraft(pick))
                val currentText = result.getString("text")
                require(canPickForwardText(sourceMessageId, "NONE", currentText, "plain", false))
                reviewText = currentText
                error = null
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                reviewText = null
                error = draftError(e)
                break
            }
            delay(3000)
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy && draftId == null) onDismiss() },
        title = { Text(if (draftId == null) "建立轉傳草稿" else "檢查轉傳草稿") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("只供本機檢查。不會傳送，也不會加上 LINE 轉傳標記。")
                if (draftId == null && selected == null) {
                    Text("選擇目標聊天", fontWeight = FontWeight.Bold)
                    val targets = choices
                    if (targets == null) {
                        if (error == null) Loading() else TextButton(onClick = { reload++ }) { Text("重試載入") }
                    } else {
                        if (targets.isNotEmpty()) OutlinedTextField(query, { query = it.take(120) }, label = { Text("搜尋名稱或聊天 ID") }, singleLine = true)
                        if (more) Text("只顯示最近的 200 個符合條件的聊天。", fontSize = 12.sp)
                        val filtered = targets.filter { it.name.contains(query, ignoreCase = true) || it.id.contains(query, ignoreCase = true) }
                        if (filtered.isEmpty()) Text(if (query.isEmpty()) "沒有可選的其他聊天" else "找不到符合的聊天")
                        else LazyColumn(Modifier.heightIn(max = 240.dp)) {
                            items(filtered, key = { it.id }) { candidate ->
                                TextButton(onClick = { selected = candidate; error = null }, modifier = Modifier.fillMaxWidth()) {
                                    Column(Modifier.fillMaxWidth()) {
                                        Text(candidate.displayName, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                        Text(candidate.id, fontSize = 11.sp)
                                    }
                                }
                            }
                        }
                    }
                } else {
                    selected?.let {
                        Text("目標聊天：${it.displayName}", fontWeight = FontWeight.Bold, maxLines = 2, overflow = TextOverflow.Ellipsis)
                        Text("聊天 ID：${it.id}", fontSize = 12.sp)
                    }
                    if (draftId == null) {
                        Text("請確認目標聊天。建立之後會再顯示原訊息供檢查。")
                    } else if (reviewText == null) {
                        if (error == null) Loading("檢查中…")
                        else TextButton(onClick = { error = null; reread++ }, enabled = !busy) { Text("重新檢查") }
                    } else {
                        Text(reviewText.orEmpty(), modifier = Modifier.fillMaxWidth().heightIn(max = 220.dp).verticalScroll(rememberScrollState()))
                    }
                }
                (discardError ?: error)?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        dismissButton = {
            if (draftId == null) TextButton(enabled = !busy, onClick = {
                if (selected == null) onDismiss() else { selected = null; error = null }
            }) { Text(if (selected == null) "取消" else "重選") }
        },
        confirmButton = {
            val id = draftId
            val target = selected
            if (id != null) {
                Button(enabled = !busy, onClick = {
                    busy = true
                    reviewText = null
                    discardError = null
                    scope.launch {
                        try {
                            // Server's authenticated false means the handle was already absent.
                            require(client.discardForwardDraft(id).get("discarded") is Boolean)
                            onDismiss()
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            discardError = "未能確認是否已捨棄，請重試。"
                        } finally {
                            busy = false
                        }
                    }
                }) { Text("捨棄草稿") }
            } else if (target != null) {
                Button(enabled = !busy, onClick = {
                    busy = true
                    error = null
                    scope.launch {
                        try {
                            val pick = ForwardDraftSelection(sourceChatId, sourceMessageId, target.id)
                            require(pick.isValid())
                            val result = client.createForwardDraft(pick)
                            require(result.matchesDraft(pick))
                            draftId = result.getString("id")
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            error = draftError(e)
                        } finally {
                            busy = false
                        }
                    }
                }) { Text("建立並檢查") }
            }
        },
    )
}
