// node push/test.mjs : checks sign-up, reminder timing and that the phone can decrypt what is sent.
import { handle, scheduled, due } from "./lib.js";
import assert from "node:assert/strict";
const b64u = b => Buffer.from(b).toString("base64url");
const kv = new Map();
const env = { SUBS: { get: async k => kv.get(k) ?? null, put: async (k, v) => kv.set(k, v), delete: async k => kv.delete(k) } };
const vk = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
env.VAPID_JWK = JSON.stringify(await crypto.subtle.exportKey("jwk", vk.privateKey));
// a pretend phone
const ph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const pub = new Uint8Array(await crypto.subtle.exportKey("raw", ph.publicKey)), auth = crypto.getRandomValues(new Uint8Array(16));
const sub = { endpoint: "https://web.push.apple.com/abc123", keys: { p256dh: b64u(pub), auth: b64u(auth) } };
const O = { Origin: "https://lancerfy.github.io", "Content-Type": "application/json" };
const base = Date.UTC(2026, 11, 18, 9, 0, 0);
const req = (p, body, h = O) => new Request("https://w.dev" + p, { method: "POST", headers: h, body: JSON.stringify(body) });
let r = await handle(req("/sync", { sub, reminders: [{ id: "a", at: base + 5 * 60e3, title: "Yoga", body: "In 15 min" }, { id: "b", at: base + 5 * 60e3 + 20e3, title: "Call", body: "" }, { id: "old", at: base - 2 * 3600e3, title: "x" }] }), env, base);
assert.equal(r.status, 200);
assert.equal(JSON.parse(kv.get("idx")).length, 1);
r = await handle(req("/sync", { sub, reminders: [] }, { ...O, Origin: "https://evil.example" }), env, base);
assert.equal(r.status, 403);
r = await handle(req("/sync", { sub: { ...sub, endpoint: "https://evil.example/x" } }), env, base);
assert.equal(r.status, 400);
const saved = JSON.parse(kv.get([...kv.keys()].find(k => k.startsWith("s:"))));
assert.equal(saved.rem.length, 2, "old reminder dropped");
// run the cron for every minute from 9:00 to 9:10; each reminder must go exactly once
const got = [];
const fetcher = async (url, o) => { got.push(o.body); return new Response(null, { status: 201 }); };
for (let m = 0; m <= 10; m++) await scheduled(env, base + m * 60e3, fetcher);
assert.equal(got.length, 2, "each reminder sent once");
// decrypt the first like a phone would
const body = got[0], salt = body.slice(0, 16), asPub = body.slice(21, 86), ct = body.slice(86);
const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: await crypto.subtle.importKey("raw", asPub, { name: "ECDH", namedCurve: "P-256" }, false, []) }, ph.privateKey, 256));
const hk = async (s, ikm, info, n) => new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: s, info }, await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]), n * 8));
const te = s => new TextEncoder().encode(s), cat = (...a) => Buffer.concat(a.map(x => Buffer.from(x)));
const ikm = await hk(auth, shared, cat(te("WebPush: info\0"), pub, asPub), 32);
const cek = await hk(salt, ikm, te("Content-Encoding: aes128gcm\0"), 16), nonce = await hk(salt, ikm, te("Content-Encoding: nonce\0"), 12);
const pt = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["decrypt"]), ct));
const msg = JSON.parse(new TextDecoder().decode(pt.slice(0, -1)));
assert.equal(msg.title, "Yoga");
// a gone subscription gets cleaned up
await handle(req("/sync", { sub, reminders: [{ id: "c", at: base + 20 * 60e3, title: "Z" }] }), env, base);
await scheduled(env, base + 20 * 60e3, async () => new Response(null, { status: 410 }));
assert.equal(JSON.parse(kv.get("idx")).length, 0);
assert.deepEqual(due([{ at: 1000 }], 1000).length, 1);
console.log("push tests passed");
