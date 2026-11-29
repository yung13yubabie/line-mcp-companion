import { isHiddenText, type Store } from "../storage/db.ts";

const MAX_DRAFTS = 50;
const MAX_TEXT_CODEPOINTS = 2000;
const DRAFT_TTL = 24 * 60 * 60 * 1000;

type Selection = { sourceChatId: string; sourceMessageId: string; destinationChatId: string };
type DraftRow = {
	id: number;
	source_chat_id: string;
	source_message_id: string;
	destination_chat_id: string;
	created_at: number;
	source_block_epoch: number;
	target_block_epoch: number;
};
type Context = { sourceEpoch: number; targetEpoch: number };
type Draft = Selection & {
	id: `forward:${number}`;
	createdAt: number;
	status: "pending";
	format: "plain_text";
	nativeForward: false;
};

export class ForwardDraftUnavailable extends Error {
	readonly code = "forward_draft_unavailable";
	constructor() {
		super("Forward draft missing, expired, or not permitted.");
	}
}

export class ForwardDraftLimit extends Error {
	readonly code = "forward_draft_limit";
}

function selection(input: Selection): Selection {
	const { sourceChatId, sourceMessageId, destinationChatId } = input;
	for (const id of [sourceChatId, destinationChatId]) {
		if (typeof id !== "string" || !id || id.length > 128 || /[\s\p{Cc}]/u.test(id)) {
			throw new ForwardDraftUnavailable();
		}
	}
	if (typeof sourceMessageId !== "string" || !/^[0-9]{1,32}$/.test(sourceMessageId) || sourceChatId === destinationChatId) {
		throw new ForwardDraftUnavailable();
	}
	return { sourceChatId, sourceMessageId, destinationChatId };
}

function view(row: DraftRow): Draft {
	return {
		id: `forward:${row.id}`, sourceChatId: row.source_chat_id, sourceMessageId: row.source_message_id,
		destinationChatId: row.destination_chat_id, createdAt: row.created_at,
		status: "pending", format: "plain_text", nativeForward: false,
	};
}

/**
 * Storage slice for an eventual authenticated human review UI only.
 * Do not register as an MCP/AI tool. There is no approval or dispatch method, and
 * no sender or outbox integration. The source message is not copied to storage.
 */
export class TextForwardDrafts {
	#store: Store;
	#now: () => number;

	constructor(store: Store, now: () => number = Date.now) {
		this.#store = store;
		this.#now = now;
	}

	#chatEpoch(chatId: string): number {
		let state: { allowed: number; cfg_chat_id: string | null; ai_blocked: number | null; ai_block_epoch: number | null } | undefined;
		try {
			state = this.#store.db.prepare(
				`SELECT c.allowed, a.chat_id AS cfg_chat_id, a.ai_blocked, a.ai_block_epoch
				 FROM chat c LEFT JOIN chat_ai a ON a.chat_id = c.id WHERE c.id = ?`,
			).get(chatId) as typeof state;
		} catch {
			// No policy schema (or unreadable current policy) is not permission.
			throw new ForwardDraftUnavailable();
		}
		if (!state || state.allowed !== 1) throw new ForwardDraftUnavailable();
		if (state.cfg_chat_id === null) return 0; // unconfigured policy is not locally blocked
		if (state.ai_blocked !== 0 || typeof state.ai_block_epoch !== "number"
			|| !Number.isSafeInteger(state.ai_block_epoch) || state.ai_block_epoch < 0) {
			throw new ForwardDraftUnavailable();
		}
		return state.ai_block_epoch;
	}

	#requireCurrent(pick: Selection): Context {
		// There is no live LINE upstream block lookup. Both endpoints must pass
		// current local authorization and app block state before retrieving text.
		if (this.#store.getSetting("ai_kill_switch") === "on") throw new ForwardDraftUnavailable();
		const sourceEpoch = this.#chatEpoch(pick.sourceChatId);
		const targetEpoch = this.#chatEpoch(pick.destinationChatId);
		return { sourceEpoch, targetEpoch };
	}

	#readText(pick: Selection): string {
		const message = this.#store.db.prepare(
			"SELECT text, hidden, content_type, decrypt_state FROM message WHERE chat_id = ? AND id = ?",
		).get(pick.sourceChatId, pick.sourceMessageId);
		const text = message?.text;
		if (!message || message.hidden !== null || message.content_type !== "NONE"
			|| (message.decrypt_state !== "plain" && message.decrypt_state !== "decrypted")
			|| typeof text !== "string" || !text.trim() || isHiddenText(text) || text.includes("\0")
			|| text.length > MAX_TEXT_CODEPOINTS * 2 || [...text].length > MAX_TEXT_CODEPOINTS) {
			throw new ForwardDraftUnavailable();
		}
		return text;
	}

	/** Minimal local picker: no message previews, AI state, or member details. */
	listDestinationChoices(sourceChatId: string): { choices: { id: string; name: string }[]; more: boolean } {
		if (!sourceChatId || sourceChatId.length > 128 || /[\s\p{Cc}]/u.test(sourceChatId)) throw new ForwardDraftUnavailable();
		return this.#store.transaction(() => {
			if (this.#store.getSetting("ai_kill_switch") === "on") throw new ForwardDraftUnavailable();
			this.#chatEpoch(sourceChatId);
			const rows = this.#store.db.prepare(
				`SELECT c.id, substr(c.name, 1, 120) AS name
				 FROM chat c LEFT JOIN chat_ai a ON a.chat_id = c.id
				 WHERE c.id <> ? AND c.allowed = 1 AND length(c.id) BETWEEN 1 AND 128
				 AND (a.chat_id IS NULL OR (a.ai_blocked = 0 AND typeof(a.ai_block_epoch) = 'integer'
				 AND a.ai_block_epoch BETWEEN 0 AND 9007199254740991))
				 ORDER BY c.last_message_at DESC, c.id LIMIT 201`,
			).all(sourceChatId) as { id: string; name: string | null }[];
			return {
				choices: rows.slice(0, 200).filter((row) => !/[\s\p{Cc}]/u.test(row.id))
					.map((row) => ({ id: row.id, name: row.name ?? "" })),
				more: rows.length > 200,
			};
		});
	}

	createManualSelection(input: Selection): Draft {
		const pick = selection(input);
		const store = this.#store;
		const now = this.#now();
		return store.transaction(() => {
			const { sourceEpoch, targetEpoch } = this.#requireCurrent(pick);
			this.#readText(pick);
			store.db.prepare("DELETE FROM local_text_forward_draft WHERE created_at <= ?").run(now - DRAFT_TTL);
			const existing = store.db.prepare(
				"SELECT * FROM local_text_forward_draft WHERE source_chat_id = ? AND source_message_id = ? AND destination_chat_id = ?",
			).get(pick.sourceChatId, pick.sourceMessageId, pick.destinationChatId) as DraftRow | undefined;
			if (existing) {
				if (existing.source_block_epoch === sourceEpoch && existing.target_block_epoch === targetEpoch) return view(existing);
				store.db.prepare("DELETE FROM local_text_forward_draft WHERE id = ?").run(existing.id);
			}
			const { n } = store.db.prepare("SELECT count(*) AS n FROM local_text_forward_draft").get() as { n: number };
			if (n >= MAX_DRAFTS) throw new ForwardDraftLimit("Forward review draft limit reached.");
			const row = store.db.prepare(
				`INSERT INTO local_text_forward_draft(source_chat_id, source_message_id, destination_chat_id,
				 source_block_epoch, target_block_epoch, created_at) VALUES (?, ?, ?, ?, ?, ?) RETURNING *`,
			).get(pick.sourceChatId, pick.sourceMessageId, pick.destinationChatId, sourceEpoch, targetEpoch, now) as DraftRow;
			return view(row);
		});
	}

	/** Resolve a selected local draft. Return only its plain text, not sender/metadata/attachments. */
	review(draftId: string): Draft & { text: string } {
		const id = this.#dbId(draftId);
		const now = this.#now();
		return this.#store.transaction(() => {
			const row = this.#store.db.prepare(
				"SELECT * FROM local_text_forward_draft WHERE id = ? AND created_at > ?",
			).get(id, now - DRAFT_TTL) as DraftRow | undefined;
			if (!row) throw new ForwardDraftUnavailable();
			const draft = view(row);
			const { sourceEpoch, targetEpoch } = this.#requireCurrent(draft);
			if (row.source_block_epoch !== sourceEpoch || row.target_block_epoch !== targetEpoch) throw new ForwardDraftUnavailable();
			return { ...draft, text: this.#readText(draft) };
		});
	}

	discard(draftId: string): boolean {
		const id = this.#dbId(draftId);
		return Number(this.#store.db.prepare("DELETE FROM local_text_forward_draft WHERE id = ?").run(id).changes) === 1;
	}

	#dbId(draftId: string): number {
		// Keep this identifier incompatible with the existing numeric send queue IDs.
		if (typeof draftId !== "string" || !/^forward:[1-9][0-9]{0,15}$/.test(draftId)) {
			throw new ForwardDraftUnavailable();
		}
		const id = Number(draftId.slice("forward:".length));
		if (!Number.isSafeInteger(id)) throw new ForwardDraftUnavailable();
		return id;
	}
}
