/** Local runtime integration: real SQLite/Control HTTP, no LINE session or remote delivery. */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { openDatabase } from "../src/storage/db.ts";
import { SCHEMA_SQL } from "../src/storage/schema.ts";
import { Whitelist } from "../src/whitelist.ts";
import { AiPolicy } from "../src/ai/policy.ts";
import { Audit } from "../src/ai/audit.ts";
import { Outbox } from "../src/ai/outbox.ts";
import { AiService } from "../src/ai/service.ts";
import { controlProof, startControlHttp } from "../src/control/server.ts";

const CHAT = "c_ai_block_integration";
const OTHER = "u_ai_block_other";
const hash = (s: string) => createHash("sha256").update(s).digest("hex");

test("authenticated Control block cancels old queue and prevents work without affecting other chats or warnings", async () => {
	const home = mkdtempSync(join(tmpdir(), "line-ai-block-"));
	const store = openDatabase(join(home, "local.db"));
	const whitelist = new Whitelist(store);
	const policy = new AiPolicy(store);
	const audit = new Audit(store);
	const attempted: string[] = [];
	const unavailable = async (chatId: string) => { attempted.push(chatId); throw new Error("no delivery permitted in local test"); };
	const outbox = new Outbox(store, policy, audit, { sendText: unavailable, sendImage: unavailable, sendSticker: unavailable });
	const ai = new AiService(store, policy, outbox, audit, { home, getKey: () => undefined });
	const token = randomBytes(32).toString("hex");
	const { server, url } = await startControlHttp({
		store, whitelist, ai, login: () => ({ phase: "logged_out" }), startQrLogin: () => {},
	}, { port: 0, token, hmacOnly: true });

	async function http(path: string, body?: object) {
		const target = "/control" + path;
		const nonce = randomBytes(16).toString("hex");
		const ts = Date.now();
		const method = body ? "POST" : "GET";
		const raw = body ? JSON.stringify(body) : "";
		const auth = controlProof(token, `req:${nonce}:${ts}:${method}:${target}:${hash(raw)}`);
		const resp = await fetch(new URL(target, url), {
			method, headers: { "x-lma-nonce": nonce, "x-lma-auth": `v1 ${ts}.${auth}`, "content-type": "application/json" },
			body: body ? raw : undefined,
		});
		const txt = await resp.text();
		assert.equal(resp.headers.get("x-lma-proof"), controlProof(token, `resp:${nonce}:${method}:${target}:${resp.status}:${hash(txt)}`));
		return { status: resp.status, data: JSON.parse(txt) };
	}

	try {
		store.upsertChat({ id: CHAT, type: "GROUP", name: "Test group" });
		store.upsertChat({ id: OTHER, type: "USER", name: "Test user" });
		for (const id of [CHAT, OTHER]) whitelist.set(id, true);
		store.insertMessage({ chatId: CHAT, id: "1", senderMid: "test_sender", sentAt: Date.now(), text: "local test sample" });
		policy.setAiEnabled(true);
		policy.setDailyCap(20);
		assert.equal((await http("/chat_ai", { chat_id: CHAT, ai_allowed: true, mode: "auto", delay_sec: 3600 })).status, 200);
		assert.equal((await http("/trust", { chat_id: CHAT, feature: "ai", state: "auto" })).status, 200);
		assert.equal((await http("/chat_ai", { chat_id: OTHER, ai_allowed: true, mode: "suggest" })).status, 200);
		const scheduled = outbox.enqueue({ chatId: CHAT, kind: "text", text: "scheduled test", origin: "auto" }, "auto").item;
		const pending = outbox.enqueue({ chatId: CHAT, kind: "text", text: "pending test", origin: "ui", forcePending: true }, "ui").item;
		const other = outbox.enqueue({ chatId: OTHER, kind: "text", text: "other test", origin: "ui", forcePending: true }, "ui").item;
		const warning = outbox.enqueueWarning(CHAT, "synthetic warning", "1", "synthetic");
		assert.equal(scheduled.status, "approved");
		assert.equal(pending.status, "pending");

		assert.equal((await fetch(new URL("/control/chat_ai", url), {
			method: "POST", headers: { authorization: `Bearer ${token}` }, body: JSON.stringify({ chat_id: CHAT, ai_blocked: true }),
		})).status, 401);
		assert.equal((await http("/chat_ai", { chat_id: CHAT, ai_blocked: "true" })).status, 400);
		assert.equal(policy.get(CHAT).ai_blocked, false);
		const blocked = await http("/chat_ai", { chat_id: CHAT, ai_blocked: true });
		assert.equal(blocked.status, 200);
		assert.equal(blocked.data.ai_blocked, true);
		assert.equal(blocked.data.ai_allowed, true);
		assert.equal(blocked.data.trust.ai, "review");
		assert.equal(whitelist.isAllowed(CHAT), true);
		assert.equal(outbox.get(warning.id)?.status, "pending");
		assert.equal(outbox.get(other.id)?.status, "pending");

		const expired = await http("/queue?status=expired");
		assert.deepEqual(new Set(expired.data.map((row: {id: number}) => row.id)), new Set([scheduled.id, pending.id]));
		for (const item of [scheduled, pending]) {
			const saved = outbox.get(item.id);
			assert.equal(saved?.error, "ai_chat_blocked");
			assert.equal(saved?.scheduled_at, null);
			assert.notEqual((await http("/queue/approve", { id: item.id })).status, 200);
		}
		for (const [path, payload] of [
			["/suggest", { chat_id: CHAT }],
			["/image", { chat_id: CHAT, prompt: "test" }],
			["/social/draft", { chat_id: CHAT, platform: "threads" }],
			["/send", { chat_id: CHAT, text: "test" }],
			["/trust", { chat_id: CHAT, feature: "ai", state: "auto" }],
		] as const) {
			const result = await http(path, payload);
			assert.equal(result.status, 409);
			assert.equal(result.data.error, "ai_chat_blocked");
		}
		assert.equal((await http("/chat_ai", { chat_id: CHAT, ai_allowed: true, min_interval_sec: 60 })).data.ai_blocked, true);
		const reloaded = openDatabase(join(home, "local.db"));
		try {
			const restored = new AiPolicy(reloaded);
			assert.equal(restored.get(CHAT).ai_blocked, true);
			assert.equal(restored.get(CHAT).min_interval_sec, 60);
			assert.equal(restored.blockEpoch(CHAT), 1);
		} finally { reloaded.close(); }
		assert.equal((await http("/chat_ai", { chat_id: CHAT, ai_blocked: false })).data.trust.ai, "review");
		assert.equal(await outbox.processDue(), 0);
		assert.deepEqual(attempted, []);
		assert.equal(outbox.get(scheduled.id)?.status, "expired");
		assert.equal(outbox.enqueue({ chatId: CHAT, kind: "text", text: "new", origin: "auto" }, "auto").route, "pending");
	} finally {
		ai.stop();
		await new Promise<void>((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
		store.close();
		rmSync(home, { recursive: true, force: true });
	}
});

test("legacy database preserves allowlist, trust and cadence upon opening schema with an explicit block", () => {
	const home = mkdtempSync(join(tmpdir(), "line-ai-block-migration-"));
	try {
		const path = join(home, "legacy.db");
		const legacy = new DatabaseSync(path);
		legacy.exec(SCHEMA_SQL.split("\n").filter((line) => !/^  ai_block(?:ed|_epoch)\s/.test(line)).join("\n"));
		legacy.prepare("INSERT INTO chat(id, type, allowed, updated_at) VALUES (?, 'USER', 1, 1)").run(CHAT);
		legacy.prepare("INSERT INTO chat_ai(chat_id, ai_allowed, confirm_send, mode, min_interval_sec, updated_at) VALUES (?,1,0,'auto',47,1)").run(CHAT);
		legacy.close();
		const store = openDatabase(path);
		try {
			const policy = new AiPolicy(store);
			assert.equal(policy.get(CHAT).ai_blocked, false);
			assert.equal(policy.blockEpoch(CHAT), 0);
			assert.equal(policy.get(CHAT).min_interval_sec, 47);
			assert.equal(policy.get(CHAT).ai_trust, "auto");
			assert.equal(policy.set(CHAT, { ai_blocked: true }).ai_trust, "review");
		} finally { store.close(); }
	} finally { rmSync(home, { recursive: true, force: true }); }
});
