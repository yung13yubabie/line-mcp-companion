import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { AiPolicy } from "../src/ai/policy.ts";
import { controlProof, startControlHttp } from "../src/control/server.ts";
import { TextForwardDrafts, ForwardDraftUnavailable } from "../src/forward/drafts.ts";
import { openDatabase, type Store } from "../src/storage/db.ts";
import { Whitelist } from "../src/whitelist.ts";

// Exact ID intentionally above JS's integer range. No real chats or LINE client.
const FROM = "c.synthetic-source";
const TO = "u.synthetic-destination";
const ID = "90071992547409931234";
const TEXT = "Synthetic workshop announcement";
const PICK = { sourceChatId: FROM, sourceMessageId: ID, destinationChatId: TO };
function seed(store: Store): void {
	store.upsertChat({ id: FROM, type: "GROUP" });
	store.upsertChat({ id: TO, type: "USER" });
	store.setAllowed(FROM, true);
	store.setAllowed(TO, true);
	store.insertMessage({ chatId: FROM, id: ID, sentAt: Date.now(), text: TEXT });
}
const count = (s: Store, table: "outbox" | "ai_log" | "audit_log" | "local_text_forward_draft") =>
	(s.db.prepare("SELECT count(*) AS n FROM " + table).get() as { n: number }).n;

test("manual text forward survives restart as reference-only pending, never a native forward or outbox item", () => {
	const temp = mkdtempSync(join(tmpdir(), "line-forward-drafts-"));
	const path = join(temp, "test.sqlite");
	let store = openDatabase(path);
	try {
		seed(store);
		const policy = new AiPolicy(store);
		policy.set(TO, { ai_allowed: true, mode: "auto" });
		policy.setTrust(TO, "ai", "auto");
		policy.setAiEnabled(true);
		const draft = new TextForwardDrafts(store).createManualSelection(PICK);
		assert.equal(draft.status, "pending");
		assert.equal(draft.nativeForward, false);
		assert.equal(draft.format, "plain_text");
		assert.equal("text" in draft, false);
		assert.equal(count(store, "outbox"), 0);
		assert.equal(count(store, "ai_log"), 0);
		const row = store.db.prepare("SELECT * FROM local_text_forward_draft").get();
		assert.doesNotMatch(JSON.stringify(row), /Synthetic workshop announcement/);
		assert.equal(row?.source_message_id, ID);
		store.close();
		store = openDatabase(path);
		const service = new TextForwardDrafts(store);
		assert.deepEqual(service.review(draft.id), { ...draft, text: TEXT });
		assert.equal(service.createManualSelection(PICK).id, draft.id);
		assert.equal(service.discard(draft.id), true);
		assert.equal(service.discard(draft.id), false);
		assert.throws(() => service.review(draft.id), ForwardDraftUnavailable);
	} finally {
		store.close();
		rmSync(temp, { recursive: true, force: true });
	}
});

test("rechecks each allowlist and both app block epochs; revocation and source changes invalidate existing drafts", () => {
	const store = openDatabase(":memory:");
	try {
		seed(store);
		const service = new TextForwardDrafts(store);
		const policy = new AiPolicy(store);
		for (const chatId of [FROM, TO]) {
			const id = service.createManualSelection(PICK).id;
			store.setAllowed(chatId, false);
			assert.throws(() => service.review(id), ForwardDraftUnavailable);
			assert.throws(() => service.createManualSelection(PICK), ForwardDraftUnavailable);
			store.setAllowed(chatId, true);
			assert.throws(() => service.review(id), ForwardDraftUnavailable);

			const prior = service.createManualSelection(PICK).id;
			policy.set(chatId, { ai_blocked: true });
			assert.throws(() => service.review(prior), ForwardDraftUnavailable);
			assert.throws(() => service.createManualSelection(PICK), ForwardDraftUnavailable);
			policy.set(chatId, { ai_blocked: false });
			assert.throws(() => service.review(prior), ForwardDraftUnavailable);
			assert.notEqual(service.createManualSelection(PICK).id, prior);
		}
		const draft = service.createManualSelection(PICK);
		policy.setKillSwitch(true);
		assert.throws(() => service.review(draft.id), ForwardDraftUnavailable);
		assert.throws(() => service.createManualSelection(PICK), ForwardDraftUnavailable);
		policy.setKillSwitch(false);
		assert.equal(store.markHidden(FROM, ID, "unsent"), true);
		assert.throws(() => service.review(draft.id), ForwardDraftUnavailable);
		assert.throws(() => service.createManualSelection(PICK), ForwardDraftUnavailable);
		assert.equal(count(store, "local_text_forward_draft"), 0);
		assert.equal(count(store, "outbox"), 0);
	} finally {
		store.close();
	}
});

test("fails closed for invalid selections, unreadable policy, expired drafts and nonplain source", () => {
	const store = openDatabase(":memory:");
	try {
		seed(store);
		let now = Number(Date.now());
		const service = new TextForwardDrafts(store, () => now);
		for (const pick of [
			{ ...PICK, destinationChatId: FROM },
			{ ...PICK, sourceChatId: TO },
			{ ...PICK, destinationChatId: "missing" },
			{ ...PICK, sourceMessageId: "0x02" },
		]) assert.throws(() => service.createManualSelection(pick), ForwardDraftUnavailable);
		for (const [i, opts] of [
			{ contentType: "IMAGE", text: "synthetic caption" },
			{ decryptState: "missing_key", text: "synthetic unavailable content" },
			{ text: "This message was unsent." },
			{ text: " ".repeat(3) },
			{ text: "x".repeat(2001) },
		].entries()) {
			const id = String(i + 7);
			store.insertMessage({ chatId: FROM, id, sentAt: now, ...opts });
			assert.throws(() => service.createManualSelection({ ...PICK, sourceMessageId: id }), ForwardDraftUnavailable);
		}
		const id = service.createManualSelection(PICK).id;
		now += 24 * 60 * 60 * 1000;
		assert.throws(() => service.review(id), ForwardDraftUnavailable);
		assert.notEqual(service.createManualSelection(PICK).id, id);
		store.db.exec("ALTER TABLE chat_ai DROP COLUMN ai_block_epoch");
		assert.throws(() => service.createManualSelection(PICK), ForwardDraftUnavailable);
	} finally {
		store.close();
	}
});

test("destination picker returns only bounded explicitly allowed nonblocked chat references", () => {
	const store = openDatabase(":memory:");
	try {
		seed(store);
		const drafts = new TextForwardDrafts(store);
		const policy = new AiPolicy(store);
		const denied = "c.synthetic-denied";
		store.upsertChat({ id: denied, name: "Do not disclose", type: "GROUP" });
		assert.deepEqual(drafts.listDestinationChoices(FROM), { choices: [{ id: TO, name: "" }], more: false });
		policy.set(TO, { ai_blocked: true });
		assert.deepEqual(drafts.listDestinationChoices(FROM), { choices: [], more: false });
		policy.set(TO, { ai_blocked: false });
		for (let i = 0; i < 205; i++) {
			const id = `c.synthetic-allowed.${i}`;
			store.upsertChat({ id, name: "x".repeat(160), type: "GROUP" });
			store.setAllowed(id, true);
		}
		const limited = drafts.listDestinationChoices(FROM);
		assert.equal(limited.more, true);
		assert.equal(limited.choices.length, 200);
		assert.ok(limited.choices.every((row) => row.id !== denied && row.id !== FROM && row.name.length <= 120));
		store.setAllowed(FROM, false);
		assert.throws(() => drafts.listDestinationChoices(FROM), ForwardDraftUnavailable);
		store.setAllowed(FROM, true);
		policy.setKillSwitch(true);
		assert.throws(() => drafts.listDestinationChoices(FROM), ForwardDraftUnavailable);
		policy.setKillSwitch(false);
		store.db.exec("ALTER TABLE chat_ai DROP COLUMN ai_block_epoch");
		assert.throws(() => drafts.listDestinationChoices(FROM), ForwardDraftUnavailable);
	} finally {
		store.close();
	}
});

test("signed local Control creates, reviews and discards a pending text draft; no unauthenticated or approval path", async () => {
	const store = openDatabase(":memory:");
	seed(store);
	const token = "synthetic-assembly-control-token";
	const { server, url } = await startControlHttp({
		store, whitelist: new Whitelist(store),
		login: () => ({ phase: "logged_out" }),
		startQrLogin: () => { throw new Error("must not start LINE"); },
	}, { port: 0, token, hmacOnly: true });
	const area = "/text-forward-drafts";
	const create = { source_chat_id: FROM, source_message_id: ID, destination_chat_id: TO };
	const post = async (route: string, payload: object) => {
		const body = JSON.stringify(payload);
		const nonce = randomBytes(16).toString("hex");
		const ts = Date.now();
		const path = "/control" + area + route;
		const sha = createHash("sha256").update(body).digest("hex");
		const response = await fetch(url + area + route, {
			method: "POST", body,
			headers: { "x-lma-nonce": nonce, "x-lma-auth": `v1 ${ts}.${controlProof(token, `req:${nonce}:${ts}:POST:${path}:${sha}`)}` },
		});
		const text = await response.text();
		const replyDigest = createHash("sha256").update(text).digest("hex");
		assert.equal(response.headers.get("x-lma-proof"), controlProof(token, `resp:${nonce}:POST:${path}:${response.status}:${replyDigest}`));
		assert.equal(response.headers.get("cache-control"), "no-store");
		return { status: response.status, body: JSON.parse(text) };
	};
	try {
		assert.equal((await fetch(url + area + "/create", { method: "POST", body: JSON.stringify(create) })).status, 401);
		const destinationPayload = { source_chat_id: FROM };
		assert.equal((await fetch(url + area + "/destinations", { method: "POST", body: JSON.stringify(destinationPayload) })).status, 401);
		assert.deepEqual(await post("/destinations", destinationPayload), { status: 200, body: { choices: [{ id: TO, name: "" }], more: false } });
		assert.equal((await post("/destinations", { ...destinationPayload, secret: "untrusted" })).status, 400);
		assert.equal((await post("/create", { ...create, text: "untrusted request text" })).status, 400);
		const created = await post("/create", create);
		assert.equal(created.status, 200);
		assert.equal(created.body.status, "pending");
		assert.equal("text" in created.body, false);
		const id = created.body.id;
		assert.match(id, /^forward:[0-9]+$/);
		assert.equal((await post("/review", { id: 1 })).status, 400);
		const review = await post("/review", { id });
		assert.equal(review.body.text, TEXT);
		assert.equal(review.body.nativeForward, false);
		assert.equal((await post("/approve", { id })).status, 404);
		const newDraft = await post("/discard", { id });
		assert.equal(newDraft.body.discarded, true);
		assert.equal((await post("/review", { id })).status, 403);
		assert.equal(count(store, "outbox"), 0);
	} finally {
		await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
		store.close();
	}
});
