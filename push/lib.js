// Bloom planner reminders (Cloudflare Worker, free plan).
// - The app sends its push sign-up plus the next 7 days of reminders (time, task title) whenever they change.
// - Every minute the cron sends the reminders that fall due in that minute, encrypted for each phone (RFC 8291).
// - Nothing is written on a normal minute, so it stays well inside the free KV limits.
// KV keys: s:<hash of endpoint> = {endpoint, keys, rem:[{id, at, title, body}]}, idx = list of those keys.
const SITE_ORIGIN = "https://lancerfy.github.io";
const CONTACT = "https://lancerfy.github.io/bloom-planner/";
const PUSH_HOSTS = [/^fcm\.googleapis\.com$/, /^android\.googleapis\.com$/, /^updates\.push\.services\.mozilla\.com$/, /^web\.push\.apple\.com$/, /\.notify\.windows\.com$/];
const MAX_SUBS = 20, MAX_BODY = 60000, MAX_REM = 300;

const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const fromB64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const enc = s => new TextEncoder().encode(s);
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

function validEndpoint(e) {
  if (typeof e !== "string" || e.length > 1024) return false;
  let u; try { u = new URL(e); } catch { return false; }
  return u.protocol === "https:" && !u.username && !u.password && !u.port && PUSH_HOSTS.some(r => r.test(u.hostname));
}
function cleanSub(b) {
  if (!b || typeof b !== "object" || !validEndpoint(b.endpoint)) return null;
  const k = b.keys;
  if (!k || typeof k !== "object" || typeof k.p256dh !== "string" || typeof k.auth !== "string") return null;
  if (!/^[A-Za-z0-9_-]{86,88}={0,2}$/.test(k.p256dh) || !/^[A-Za-z0-9_-]{21,24}={0,2}$/.test(k.auth)) return null;
  let p, a; try { p = fromB64u(k.p256dh.replace(/=+$/, "")); a = fromB64u(k.auth.replace(/=+$/, "")); } catch { return null; }
  if (p.length !== 65 || p[0] !== 4 || a.length !== 16) return null;
  return { endpoint: b.endpoint, keys: { p256dh: k.p256dh.replace(/=+$/, ""), auth: k.auth.replace(/=+$/, "") } };
}
function cleanRem(list, now) {
  if (!Array.isArray(list)) return [];
  const s = (v, n) => typeof v === "string" ? v.slice(0, n) : "";
  return list.filter(r => r && Number.isFinite(r.at) && r.at > now - 3600e3 && r.at < now + 9 * 86400e3)
    .slice(0, MAX_REM).map(r => ({ id: s(r.id, 60), at: Math.round(r.at), title: s(r.title, 100), body: s(r.body, 160) }));
}
async function keyId(endpoint) { return "s:" + b64u(await crypto.subtle.digest("SHA-256", enc(endpoint))).slice(0, 32); }
function jwk(env) { const k = JSON.parse(env.VAPID_JWK); if (!k.d || !k.x || !k.y) throw new Error("bad key"); return k; }
function publicKey(env) { const k = jwk(env); return b64u(new Uint8Array([4, ...fromB64u(k.x), ...fromB64u(k.y)])); }
async function vapidHeader(env, endpoint) {
  const k = jwk(env);
  const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", d: k.d, x: k.x, y: k.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64u(enc(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64u(enc(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: CONTACT })));
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc(head + "." + body));
  return `vapid t=${head}.${body}.${b64u(sig)}, k=${publicKey(env)}`;
}
async function hkdf(salt, ikm, info, bytes) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, bytes * 8));
}
async function encrypt(keys, text) {
  const ua = fromB64u(keys.p256dh), auth = fromB64u(keys.auth);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", ua, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(auth, shared, cat(enc("WebPush: info\0"), ua, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, enc("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, enc("Content-Encoding: nonce\0"), 12);
  const ck = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, ck, cat(enc(text), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0]), new Uint8Array([65]), asPub, ct);
}
function cors(req) {
  const o = req.headers.get("Origin");
  return o === SITE_ORIGIN ? { "Access-Control-Allow-Origin": o, "Access-Control-Allow-Methods": "GET, POST", "Access-Control-Allow-Headers": "Content-Type", "Access-Control-Max-Age": "86400", "Vary": "Origin" } : {};
}
const json = (obj, status, h) => new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...h } });
const getIdx = async env => { try { return JSON.parse((await env.SUBS.get("idx")) || "[]"); } catch { return []; } };

async function handle(req, env, now = Date.now()) {
  const url = new URL(req.url), h = cors(req);
  if (req.method === "OPTIONS") return new Response(null, { status: h["Access-Control-Allow-Origin"] ? 204 : 403, headers: h });
  if (req.method === "GET" && url.pathname === "/vapid") return json({ key: publicKey(env) }, 200, h);
  if (req.method === "POST" && (url.pathname === "/sync" || url.pathname === "/unsubscribe")) {
    if (!h["Access-Control-Allow-Origin"]) return json({ error: "origin" }, 403, h);
    if (!/^application\/json\b/.test(req.headers.get("Content-Type") || "")) return json({ error: "type" }, 415, h);
    const t = await req.text(); if (t.length > MAX_BODY) return json({ error: "too big" }, 413, h);
    let b; try { b = JSON.parse(t); } catch { return json({ error: "bad request" }, 400, h); }
    const sub = cleanSub(b && b.sub);
    if (!sub) return json({ error: "bad subscription" }, 400, h);
    const id = await keyId(sub.endpoint), idx = await getIdx(env);
    if (url.pathname === "/unsubscribe") {
      await env.SUBS.delete(id);
      if (idx.includes(id)) await env.SUBS.put("idx", JSON.stringify(idx.filter(x => x !== id)));
      return json({ ok: true }, 200, h);
    }
    if (!idx.includes(id)) {
      if (idx.length >= MAX_SUBS) return json({ error: "full" }, 429, h);
      idx.push(id); await env.SUBS.put("idx", JSON.stringify(idx));
    }
    const val = JSON.stringify({ ...sub, rem: cleanRem(b.reminders, now) });
    if ((await env.SUBS.get(id)) !== val) await env.SUBS.put(id, val);
    return json({ ok: true }, 200, h);
  }
  if (req.method === "POST" && url.pathname === "/test") {      // sends one test notification to this phone
    if (!h["Access-Control-Allow-Origin"]) return json({ error: "origin" }, 403, h);
    let b; try { b = JSON.parse(await req.text()); } catch { return json({ error: "bad request" }, 400, h); }
    const sub = cleanSub(b && b.sub); if (!sub) return json({ error: "bad subscription" }, 400, h);
    const r = await send(env, sub, { title: "Reminders are on", body: "Bloom will nudge you before your timed tasks.", tag: "bloom-test" });
    return json({ ok: r.ok, status: r.status }, 200, h);
  }
  return json({ error: "not found" }, 404, h);
}
async function send(env, sub, msg, fetcher = fetch) {
  const body = await encrypt(sub.keys, JSON.stringify(msg).slice(0, 3000));
  return fetcher(sub.endpoint, { method: "POST", body, headers: { TTL: "600", Urgency: "high", "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", Authorization: await vapidHeader(env, sub.endpoint) } });
}
// Reminders due in the minute before this cron run. The window matches the cron's 1 minute spacing, so each
// reminder goes once without needing to record it.
function due(rem, t) { return (rem || []).filter(r => r.at > t - 60e3 && r.at <= t); }
async function scheduled(env, when = Date.now(), fetcher = fetch) {
  const t = Math.floor(when / 60e3) * 60e3 + 30e3;   // cron fires at :00; count up to :30 of this minute too
  const idx = await getIdx(env); let sent = 0, removed = [];
  for (const id of idx) {
    let s; try { s = JSON.parse((await env.SUBS.get(id)) || "null"); } catch { s = null; }
    if (!s || !validEndpoint(s.endpoint)) { removed.push(id); continue; }
    for (const r of due(s.rem, t)) {
      const res = await send(env, s, { title: r.title, body: r.body, tag: "bloom-" + r.id }, fetcher);
      if (res.status === 404 || res.status === 410) { removed.push(id); break; }
      if (res.ok) sent++;
    }
  }
  if (removed.length) { for (const id of removed) await env.SUBS.delete(id); await env.SUBS.put("idx", JSON.stringify(idx.filter(x => !removed.includes(x)))); }
  return { sent, removed: removed.length };
}
export { handle, scheduled, due, cleanSub, cleanRem, validEndpoint, encrypt, json, cors };
