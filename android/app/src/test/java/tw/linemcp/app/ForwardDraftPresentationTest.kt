package tw.linemcp.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ForwardDraftPresentationTest {
    @Test fun selectionRetainsExactDecimalIdAndSeparatesChats() {
        val pick = ForwardDraftSelection("c.source", "90071992547409931234", "u.destination")
        assertTrue(pick.isValid())
        assertFalse(pick.copy(destinationChatId = pick.sourceChatId).isValid())
        assertFalse(pick.copy(destinationChatId = "u.has space").isValid())
        assertFalse(pick.copy(sourceMessageId = "1e6").isValid())
    }

    @Test fun offersOnlyVisibleReadablePlainTextWithinBounds() {
        fun eligible(text: String?, type: String = "NONE", state: String = "decrypted", hidden: Boolean = false) =
            canPickForwardText("23", type, text, state, hidden)
        assertTrue(eligible("a"))
        assertTrue(eligible("😀".repeat(2000)))
        assertFalse(eligible("😀".repeat(2001)))
        assertFalse(eligible("   "))
        assertFalse(eligible("hi", type = "IMAGE"))
        assertFalse(eligible("hi", state = "missing_key"))
        assertFalse(eligible("hidden", hidden = true))
        assertFalse(eligible("a\u0000b"))
    }

    @Test fun reviewMustMatchAllReferencesAndRemainPendingNonNative() {
        val pick = ForwardDraftSelection("c.source", "23", "u.destination")
        fun accepts(actual: ForwardDraftSelection = pick, id: String = "forward:1", status: String = "pending", native: Boolean = false) =
            matchesForwardDraft(pick, actual, id, status, "plain_text", native)
        assertTrue(accepts())
        assertFalse(accepts(pick.copy(sourceMessageId = "24")))
        assertFalse(accepts(pick.copy(destinationChatId = "u.other")))
        assertFalse(accepts(id = "1"))
        assertFalse(accepts(status = "sent"))
        assertFalse(accepts(native = true))
    }
}
