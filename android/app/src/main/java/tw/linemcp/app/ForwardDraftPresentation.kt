package tw.linemcp.app

private val forwardSourceId = Regex("[0-9]{1,32}")
private val forwardHandle = Regex("forward:[1-9][0-9]{0,15}")
private val forbiddenChatId = Regex("[\\s\\p{Z}\\p{Cc}]")

internal fun isForwardChatId(id: String) = id.length in 1..128 && !forbiddenChatId.containsMatchIn(id)

internal fun canPickForwardText(id: String, type: String, text: String?, state: String, hidden: Boolean): Boolean =
    forwardSourceId.matches(id) && type == "NONE" && !hidden && (state == "plain" || state == "decrypted") &&
        !text.isNullOrBlank() && text.length <= 4000 && '\u0000' !in text && text.codePointCount(0, text.length) <= 2000

internal data class ForwardDestination(val id: String, val name: String) {
    val displayName: String get() = name.ifBlank { "未命名聊天" }
}

internal data class ForwardDraftSelection(val sourceChatId: String, val sourceMessageId: String, val destinationChatId: String) {
    fun isValid(): Boolean = isForwardChatId(sourceChatId) && isForwardChatId(destinationChatId) &&
        sourceChatId != destinationChatId && forwardSourceId.matches(sourceMessageId)
}

internal fun matchesForwardDraft(
    expected: ForwardDraftSelection, actual: ForwardDraftSelection, id: String, status: String, format: String, nativeForward: Boolean,
): Boolean = expected.isValid() && expected == actual && forwardHandle.matches(id) &&
    status == "pending" && format == "plain_text" && !nativeForward
