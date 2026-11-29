# Local plain-text forward review drafts

The authenticated loopback Control API can keep a local, pending draft after a human selects an existing text message and a different destination. It does not send the draft, create a send-queue item, contact LINE, or imply LINE's native forwarding marker. This API is not exposed through MCP or the automatic send pipeline. As with all Control endpoints, the calling client must hold the app's separate local credentials. The Android picker and any separate manual send path are not implemented here.

- POST /control/text-forward-drafts/create: pass exactly source_chat_id, source_message_id (decimal string), and destination_chat_id. Returns its reference and pending status without the message text.
- POST /control/text-forward-drafts/review: pass the returned opaque draft id (forward:…). Returns plain text only from the still-available source. No sender, reply markup, attachments, or LINE metadata are generated.
- POST /control/text-forward-drafts/discard: pass the returned opaque draft id (forward:…). Removes it without scheduling anything.

Both chats must be explicitly allowed and currently unblocked under local app policy. The app does not claim to know LINE's upstream contact blocking state. Revoking either chat or blocking and later unblocking it invalidates a previously selected draft. The emergency stop refuses creation and review. Recalling, changing the text or its eligibility, or deleting the source invalidates its draft. SQLite stores only references, epochs and timestamps, not a second message copy. Drafts expire for review after 24 hours; expired references are pruned when a new draft is created.

Before introducing a send button, require a separate explicit click for the actual text and recipient, recheck both chats, message identity and current permission immediately before delivery, and validate on an authorized test device. Do not turn these records into input to automatic send.
