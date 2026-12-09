import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { WebSocketServer } from "ws";

const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? "0.0.0.0";
const DATA_DIR = process.env.DATA_DIR ?? (fs.existsSync("/data") ? "/data" : ".");
const RETENTION_DAYS = Math.max(1, Number(process.env.RETENTION_DAYS ?? 30));
const RETAIN_MS = RETENTION_DAYS * 24 * 60 * 60 * 1000;
const MAX_FILE_MB = Math.max(1, Number(process.env.MAX_FILE_MB ?? 25));
const MAX_FILE_BYTES = MAX_FILE_MB * 1024 * 1024;
const FILE_CHUNK_BYTES = 128 * 1024;
const MAX_MESSAGE_BYTES = 256 * 1024;
const MAX_BLOB_BYTES = 1024 * 1024;
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL ?? "").replace(/\/+$/, "");
const TLS_CERT = process.env.TLS_CERT ?? "";
const TLS_KEY = process.env.TLS_KEY ?? "";
const ENABLE_TEST_ENDPOINTS = process.env.ENABLE_TEST_ENDPOINTS === "1";

const STATE_PATH = path.join(DATA_DIR, "state.json");
const BLOB_DIR = path.join(DATA_DIR, "blobs");
const FILE_DIR = path.join(DATA_DIR, "files");
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(BLOB_DIR, { recursive: true });
fs.mkdirSync(FILE_DIR, { recursive: true });

function emptyState() {
  return {
    devices: {},       // id -> { id, pub, createdAt }
    messages: [],      // { id, to, from, payload, createdAt, expiresAt }
    receipts: [],      // { id, to, expiresAt }
    blobs: {},         // `${id}:${idx}` -> { id, idx, to, from, size, expiresAt }
    files: {},         // `${fileId}:${idx}` -> { fileId, idx, to, from, size, expiresAt }
    pairing: {},       // code -> { code, payload, expiresAt }
    invites: {},       // token -> { token, kind, payload, expiresAt }
    sightings: [],     // { host, scanner, label, at, expiresAt }
    rate: {},          // key -> { windowStart, hits }
    deliveryTokens: {}, // token -> { recipientId, createdAt }
    blobCaps: {},      // id -> { capHash, recipientId, expiresAt }
  };
}

let state = emptyState();
if (fs.existsSync(STATE_PATH)) {
  try {
    state = Object.assign(emptyState(), JSON.parse(fs.readFileSync(STATE_PATH, "utf8")));
  } catch {
    state = emptyState();
  }
}

function saveState() {
  const tmp = `${STATE_PATH}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(state));
  fs.renameSync(tmp, STATE_PATH);
}

const sockets = new Map(); // deviceId -> Set<ws>

function pushTo(deviceId, obj) {
  const set = sockets.get(deviceId);
  if (!set || set.size === 0) return false;
  const payload = JSON.stringify(obj);
  let sent = false;
  for (const ws of set) {
    if (ws.readyState === 1) {
      try { ws.send(payload); sent = true; } catch {}
    }
  }
  return sent;
}

function wake(deviceId) {
  pushTo(deviceId, { type: "wake" });
}

function acknowledge(me, messages, blobs, receipts) {
  const msgIds = new Set(Array.isArray(messages) ? messages.map(String) : []);
  const blobIds = new Set(Array.isArray(blobs) ? blobs.map(String) : []);
  const recIds = new Set(Array.isArray(receipts) ? receipts.map(String) : []);
  const now = Date.now();
  const remaining = [];
  for (const m of state.messages) {
    if (m.to === me && msgIds.has(m.id)) {
      if (m.from !== "sealed") {
        const pushed = pushTo(m.from, { type: "delivered", id: m.id });
        if (!pushed) {
          state.receipts.push({ id: m.id, to: m.from, expiresAt: now + RETAIN_MS });
        }
      }
    } else {
      remaining.push(m);
    }
  }
  state.messages = remaining;
  state.receipts = state.receipts.filter((r) => !(r.to === me && recIds.has(r.id)));
  for (const [k, b] of Object.entries(state.blobs)) {
    if (b.to === me && blobIds.has(b.id)) {
      delete state.blobs[k];
      try { fs.unlinkSync(path.join(BLOB_DIR, `${b.id}_${b.idx}`)); } catch {}
    }
  }
  saveState();
}

function sweep(now = Date.now()) {
  let changed = false;
  const beforeMsg = state.messages.length;
  state.messages = state.messages.filter((m) => m.expiresAt > now);
  if (state.messages.length !== beforeMsg) changed = true;

  const beforeRec = state.receipts.length;
  state.receipts = state.receipts.filter((r) => r.expiresAt > now);
  if (state.receipts.length !== beforeRec) changed = true;

  for (const [k, b] of Object.entries(state.blobs)) {
    if (b.expiresAt <= now) {
      delete state.blobs[k];
      try { fs.unlinkSync(path.join(BLOB_DIR, `${b.id}_${b.idx}`)); } catch {}
      changed = true;
    }
  }
  for (const [k, f] of Object.entries(state.files)) {
    if (f.expiresAt <= now) {
      delete state.files[k];
      try { fs.unlinkSync(path.join(FILE_DIR, `${f.fileId}_${f.idx}`)); } catch {}
      changed = true;
    }
  }
  for (const [k, p] of Object.entries(state.pairing)) {
    if (p.expiresAt <= now) { delete state.pairing[k]; changed = true; }
  }
  for (const [k, inv] of Object.entries(state.invites)) {
    if (inv.expiresAt <= now) { delete state.invites[k]; changed = true; }
  }
  const beforeSight = state.sightings.length;
  state.sightings = state.sightings.filter((s) => s.expiresAt > now);
  if (state.sightings.length !== beforeSight) changed = true;

  if (changed) saveState();
}

function allowRate(key, cap, windowMs) {
  const now = Date.now();
  const entry = state.rate[key];
  if (!entry || now - entry.windowStart >= windowMs) {
    state.rate[key] = { windowStart: now, hits: 1 };
    return true;
  }
  if (entry.hits >= cap) return false;
  entry.hits += 1;
  return true;
}

function json(res, body, status = 200) {
  const data = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { "content-type": "application/json", "content-length": data.length });
  res.end(data);
}

function fail(res, status, error) {
  json(res, { error }, status);
}

function readBody(req, maxBytes = MAX_BLOB_BYTES + 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error("too_large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function canonical(id, ts, method, pathname, bodyHash) {
  return Buffer.from(`dyad-auth-v1\n${String(id).toLowerCase()}\n${ts}\n${String(method).toUpperCase()}\n${pathname}\n${bodyHash}`, "utf8");
}

function verifyEd25519(pubB64, sigB64, msg) {
  try {
    const pubRaw = Buffer.from(pubB64, "base64");
    const sigRaw = Buffer.from(sigB64, "base64");
    if (pubRaw.length !== 32 || sigRaw.length !== 64) return false;
    const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
    const keyObj = crypto.createPublicKey({ key: Buffer.concat([spkiPrefix, pubRaw]), format: "der", type: "spki" });
    return crypto.verify(null, msg, keyObj, sigRaw);
  } catch {
    return false;
  }
}

function authDevice(req, pathname, bodyBuf) {
  const id = String(req.headers["x-dyad-id"] ?? "");
  const ts = Number(req.headers["x-dyad-timestamp"] ?? 0);
  const sig = String(req.headers["x-dyad-signature"] ?? "");
  if (!/^[0-9a-f]{32}$/.test(id) || !Number.isFinite(ts) || !sig) return null;
  if (Math.abs(Date.now() - ts) > 5 * 60 * 1000) return null;
  const dev = state.devices[id];
  if (!dev) return null;
  const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
  if (!verifyEd25519(dev.pub, sig, canonical(id, ts, req.method, pathname, bodyHash))) return null;
  return id;
}

function inviteBaseUrl(req) {
  if (PUBLIC_BASE_URL) return PUBLIC_BASE_URL;
  const proto = req.headers["x-forwarded-proto"] || (TLS_CERT && TLS_KEY ? "https" : "http");
  const host = req.headers.host || `127.0.0.1:${PORT}`;
  return `${proto}://${host}`;
}

function handleVersion(res) {
  const metaPath = path.join(DATA_DIR, "version.json");
  if (fs.existsSync(metaPath)) {
    try {
      const meta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
      return json(res, meta);
    } catch {}
  }
  return json(res, { versionName: null, versionCode: 0, sha256: "", size: 0, certSha256: "", changelog: "" });
}

function handleDownloadPage(res) {
  const html = `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Download Dyad</title></head><body style="font-family:system-ui;background:#101410;color:#e7e1d5;padding:24px;max-width:36rem;margin:0 auto"><h1>Download Dyad</h1><p>Install the latest build. Android will ask you to allow installs from the browser.</p><p><a href="/download/dyad.apk" style="display:inline-block;background:#d7a15e;color:#101410;text-decoration:none;padding:12px 16px;border-radius:8px;font-weight:650">Download Dyad APK</a></p></body></html>`;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(html);
}

function handleDownloadApk(req, res) {
  const apkPath = path.join(DATA_DIR, "dyad.apk");
  if (!fs.existsSync(apkPath)) return fail(res, 404, "not_found");
  const stat = fs.statSync(apkPath);
  const total = stat.size;
  const range = req.headers.range;
  if (range && range.startsWith("bytes=")) {
    const [fromStr, toStr] = range.slice(6).split("-");
    const start = Number(fromStr || 0);
    const end = toStr ? Number(toStr) : total - 1;
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || end >= total || start > end) {
      res.writeHead(416, { "content-range": `bytes */${total}` });
      return res.end("range");
    }
    res.writeHead(206, {
      "content-type": "application/vnd.android.package-archive",
      "content-range": `bytes ${start}-${end}/${total}`,
      "content-length": end - start + 1,
      "accept-ranges": "bytes",
    });
    fs.createReadStream(apkPath, { start, end }).pipe(res);
    return;
  }
  res.writeHead(200, {
    "content-type": "application/vnd.android.package-archive",
    "content-length": total,
    "accept-ranges": "bytes",
  });
  fs.createReadStream(apkPath).pipe(res);
}

async function handleRequest(req, res) {
  const url = new URL(req.url ?? "/", `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;
  const method = req.method ?? "GET";

  sweep();

  if (method === "GET" && pathname === "/health") return json(res, { ok: true, service: "dyad-relay" });
  if (method === "GET" && pathname === "/version") return handleVersion(res);
  if (method === "GET" && pathname === "/download") return handleDownloadPage(res);
  if (method === "GET" && pathname === "/download/dyad.apk") return handleDownloadApk(req, res);
  if (pathname === "/inspect" || pathname === "/inspect.json") return fail(res, 404, "not_found");

  // Optional test endpoints (only when ENABLE_TEST_ENDPOINTS=1)
  if (ENABLE_TEST_ENDPOINTS) {
    if (method === "POST" && pathname === "/v1/test/reset") {
      state = emptyState();
      for (const dir of [BLOB_DIR, FILE_DIR]) {
        for (const f of fs.readdirSync(dir)) { try { fs.unlinkSync(path.join(dir, f)); } catch {} }
      }
      saveState();
      return json(res, { ok: true });
    }
    if (method === "POST" && pathname === "/v1/test/sweep") {
      const body = await readBody(req).catch(() => Buffer.alloc(0));
      let now = Date.now();
      try { const p = JSON.parse(body.toString("utf8")); if (p.now) now = Number(p.now); } catch {}
      sweep(now);
      return json(res, { ok: true });
    }
    if (method === "GET" && pathname === "/v1/test/stats") {
      return json(res, {
        messages: state.messages.length,
        blobs: Object.keys(state.blobs).length,
        receipts: state.receipts.length,
        devices: Object.keys(state.devices).length,
      });
    }
  }

  // GET /i/<token> — public invite landing page or single-use JSON claim
  const inviteMatch = pathname.match(/^\/i\/([A-Za-z0-9_-]{8,80})$/);
  if (inviteMatch && method === "GET") {
    const token = inviteMatch[1];
    if (req.headers["x-dyad-client"] !== "1") {
      const app = `dyad://invite/${token}`;
      const html = `<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dyad invite</title></head><body style="font-family:system-ui;background:#101410;color:#e7e1d5;padding:24px"><h1>Open this invite in Dyad</h1><p><a style="color:#d7a15e" href="${app}">Open Dyad</a></p><p>If nothing happens, install Dyad and tap the link again.</p></body></html>`;
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      return res.end(html);
    }
    const inv = state.invites[token];
    if (!inv || inv.expiresAt <= Date.now() || inv.kind !== "link") {
      delete state.invites[token];
      saveState();
      return fail(res, 404, "not_found");
    }
    delete state.invites[token];
    saveState();
    return json(res, { payload: inv.payload });
  }

  let bodyBuf;
  try {
    bodyBuf = await readBody(req);
  } catch {
    return fail(res, 413, "too_large");
  }

  // POST /v1/register (self-signed with the key being registered)
  if (method === "POST" && pathname === "/v1/register") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const routingId = String(parsed.routingId ?? "");
    const authPublicKey = String(parsed.authPublicKey ?? "");
    if (!/^[0-9a-f]{32}$/.test(routingId) || !authPublicKey) return fail(res, 400, "bad_device");
    const hdrId = String(req.headers["x-dyad-id"] ?? "");
    const ts = Number(req.headers["x-dyad-timestamp"] ?? 0);
    const sig = String(req.headers["x-dyad-signature"] ?? "");
    if (hdrId !== routingId || Math.abs(Date.now() - ts) > 5 * 60 * 1000) return fail(res, 401, "unauthorized");
    const bodyHash = crypto.createHash("sha256").update(bodyBuf).digest("hex");
    if (!verifyEd25519(authPublicKey, sig, canonical(routingId, ts, method, pathname, bodyHash))) {
      return fail(res, 401, "unauthorized");
    }
    const existing = state.devices[routingId];
    if (existing && existing.pub !== authPublicKey) return fail(res, 409, "conflict");
    state.devices[routingId] = { id: routingId, pub: authPublicKey, createdAt: existing?.createdAt ?? Date.now() };
    saveState();
    return json(res, { ok: true });
  }

  // POST /v1/sealed (anonymous Sealed Sender message submission, no X-Dyad-Id/Signature)
  if (method === "POST" && pathname === "/v1/sealed") {
    if (bodyBuf.length > MAX_MESSAGE_BYTES) return fail(res, 413, "too_large");
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const id = String(parsed.id ?? "");
    const token = String(parsed.token ?? "").toLowerCase();
    const payload = String(parsed.payload ?? "");
    if (!/^[A-Za-z0-9_-]{8,80}$/.test(id)) return fail(res, 400, "bad_id");
    if (!/^[0-9a-f]{32}$/.test(token)) return fail(res, 400, "bad_token");
    if (payload.length < 8 || payload.length > 80_000) return fail(res, 400, "bad_payload");
    const entry = state.deliveryTokens[token];
    if (!entry) return fail(res, 404, "not_found");
    const to = entry.recipientId;
    if (state.messages.some((m) => m.id === id)) return json(res, { ok: true });
    if (!allowRate("sealed:" + token, 60, 60_000)) return fail(res, 429, "rate");
    if (state.messages.filter((m) => m.to === to).length >= 1000) return fail(res, 429, "queue_full");
    const now = Date.now();
    state.messages.push({ id, to, from: "sealed", payload, createdAt: now, expiresAt: now + RETAIN_MS });
    saveState();
    pushTo(to, { type: "message", id, from: "sealed", payload, createdAt: now });
    return json(res, { ok: true });
  }

  // PUT/GET /v1/sealed-blobs/:id/:index (anonymous token upload / capability download)
  const sealedBlobMatch = pathname.match(/^\/v1\/sealed-blobs\/([A-Za-z0-9_-]{8,80})\/(\d+)$/);
  if (sealedBlobMatch && method === "PUT") {
    const blobId = sealedBlobMatch[1];
    const index = Number(sealedBlobMatch[2]);
    const token = String(req.headers["x-dyad-token"] ?? "").toLowerCase();
    const cap = String(req.headers["x-dyad-cap"] ?? "").toLowerCase();
    const chunks = Number(req.headers["x-dyad-chunks"] ?? 1);
    const total = Number(req.headers["x-dyad-total"] ?? bodyBuf.length);
    if (!/^[0-9a-f]{32}$/.test(token)) return fail(res, 400, "bad_token");
    if (cap && !/^[0-9a-f]{32}$/.test(cap)) return fail(res, 400, "bad_cap");
    if (!Number.isInteger(chunks) || chunks < 1 || chunks > 64) return fail(res, 400, "bad_chunk");
    if (!Number.isInteger(index) || index < 0 || index >= chunks) return fail(res, 400, "bad_chunk");
    if (!Number.isFinite(total) || total < 1 || total > MAX_BLOB_BYTES) return fail(res, 413, "too_large");
    if (bodyBuf.length < 1 || bodyBuf.length > 256 * 1024) return fail(res, 413, "too_large");
    const entry = state.deliveryTokens[token];
    if (!entry) return fail(res, 404, "not_found");
    if (!allowRate("sealed-blob:" + token, 240, 60_000)) return fail(res, 429, "rate");
    const to = entry.recipientId;
    const now = Date.now();
    fs.writeFileSync(path.join(BLOB_DIR, `${blobId}_${index}`), bodyBuf);
    state.blobs[`${blobId}:${index}`] = {
      id: blobId, idx: index, totalChunks: chunks, totalSize: total, to, from: "sealed", size: bodyBuf.length, expiresAt: now + RETAIN_MS,
    };
    if (cap) {
      const capHash = crypto.createHash("sha256").update(cap, "utf8").digest("hex");
      state.blobCaps[blobId] = { capHash, recipientId: to, expiresAt: now + RETAIN_MS };
    }
    saveState();
    return json(res, { ok: true });
  }
  if (sealedBlobMatch && method === "GET") {
    const blobId = sealedBlobMatch[1];
    const index = Number(sealedBlobMatch[2]);
    const cap = String(req.headers["x-dyad-cap"] ?? "").toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(cap)) return fail(res, 401, "unauthorized");
    const capEntry = state.blobCaps[blobId];
    if (!capEntry) return fail(res, 404, "not_found");
    const capHash = crypto.createHash("sha256").update(cap, "utf8").digest("hex");
    if (capEntry.capHash !== capHash) return fail(res, 404, "not_found");
    const b = state.blobs[`${blobId}:${index}`];
    if (!b || b.to !== capEntry.recipientId) return fail(res, 404, "not_found");
    const p = path.join(BLOB_DIR, `${blobId}_${index}`);
    if (!fs.existsSync(p)) return fail(res, 404, "not_found");
    const data = fs.readFileSync(p);
    res.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "X-Dyad-Chunks": String(b.totalChunks ?? 1),
      "X-Dyad-Total": String(b.totalSize ?? data.length),
    });
    return res.end(data);
  }

  // POST /v1/sealed-files & PUT/GET /v1/sealed-files/:id/:index
  if (method === "POST" && pathname === "/v1/sealed-files") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const id = String(parsed.id ?? "");
    const token = String(parsed.token ?? "").toLowerCase();
    const cap = String(parsed.cap ?? "").toLowerCase();
    const size = Number(parsed.size ?? 0);
    const chunks = Number(parsed.chunks ?? 0);
    if (!/^[A-Za-z0-9_-]{8,80}$/.test(id)) return fail(res, 400, "bad_id");
    if (!/^[0-9a-f]{32}$/.test(token)) return fail(res, 400, "bad_token");
    if (cap && !/^[0-9a-f]{32}$/.test(cap)) return fail(res, 400, "bad_cap");
    if (!Number.isInteger(chunks) || chunks < 1 || chunks > 2000) return fail(res, 400, "bad_chunk");
    if (!Number.isFinite(size) || size < 1 || size > MAX_FILE_BYTES) return fail(res, 409, "too_large");
    const entry = state.deliveryTokens[token];
    if (!entry) return fail(res, 404, "not_found");
    if (!allowRate("sealed-file:" + token, 60, 60_000)) return fail(res, 429, "rate");
    const to = entry.recipientId;
    const now = Date.now();
    const plan = [];
    let remaining = size;
    for (let i = 0; i < chunks; i++) {
      const slice = Math.min(FILE_CHUNK_BYTES, remaining);
      remaining -= slice;
      state.files[`${id}:${i}`] = { fileId: id, idx: i, to, from: "sealed", size: slice, expiresAt: now + RETAIN_MS };
      plan.push({ index: i, shard: "local" });
    }
    if (cap) {
      const capHash = crypto.createHash("sha256").update(cap, "utf8").digest("hex");
      state.blobCaps[id] = { capHash, recipientId: to, expiresAt: now + RETAIN_MS };
    }
    saveState();
    return json(res, { ok: true, chunks: plan });
  }
  const sealedFileMatch = pathname.match(/^\/v1\/sealed-files\/([A-Za-z0-9_-]{8,80})\/(\d+)$/);
  if (sealedFileMatch && method === "PUT") {
    const fileId = sealedFileMatch[1];
    const index = Number(sealedFileMatch[2]);
    const token = String(req.headers["x-dyad-token"] ?? "").toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(token)) return fail(res, 400, "bad_token");
    const entry = state.deliveryTokens[token];
    if (!entry) return fail(res, 404, "not_found");
    const f = state.files[`${fileId}:${index}`];
    if (!f || f.from !== "sealed" || f.to !== entry.recipientId) return fail(res, 404, "not_found");
    if (bodyBuf.length < 1 || bodyBuf.length > FILE_CHUNK_BYTES) return fail(res, 413, "too_large");
    fs.writeFileSync(path.join(FILE_DIR, `${fileId}_${index}`), bodyBuf);
    return json(res, { ok: true });
  }
  if (sealedFileMatch && method === "GET") {
    const fileId = sealedFileMatch[1];
    const index = Number(sealedFileMatch[2]);
    const cap = String(req.headers["x-dyad-cap"] ?? "").toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(cap)) return fail(res, 401, "unauthorized");
    const capEntry = state.blobCaps[fileId];
    if (!capEntry) return fail(res, 404, "not_found");
    const capHash = crypto.createHash("sha256").update(cap, "utf8").digest("hex");
    if (capEntry.capHash !== capHash) return fail(res, 404, "not_found");
    const f = state.files[`${fileId}:${index}`];
    if (!f || f.to !== capEntry.recipientId) return fail(res, 404, "not_found");
    const p = path.join(FILE_DIR, `${fileId}_${index}`);
    if (!fs.existsSync(p)) return fail(res, 404, "not_found");
    res.writeHead(200, { "Content-Type": "application/octet-stream" });
    return res.end(fs.readFileSync(p));
  }

  // All remaining /v1/* routes require authenticated device
  const me = authDevice(req, pathname, bodyBuf);
  if (!me) return fail(res, 401, "unauthorized");

  // POST /v1/delivery-tokens (register unlinkable per-contact delivery tokens for Sealed Sender)
  if (method === "POST" && pathname === "/v1/delivery-tokens") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const tokens = (Array.isArray(parsed.tokens) ? parsed.tokens : [])
      .map((t) => String(t).toLowerCase())
      .filter((t) => /^[0-9a-f]{32}$/.test(t))
      .slice(0, 64);
    if (tokens.length === 0) return fail(res, 400, "bad_tokens");
    const now = Date.now();
    for (const token of tokens) {
      state.deliveryTokens[token] = { recipientId: me, createdAt: now };
    }
    saveState();
    return json(res, { ok: true, count: tokens.length });
  }

  // POST /v1/pair
  if (method === "POST" && pathname === "/v1/pair") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const code = String(parsed.code ?? "").trim();
    const payload = String(parsed.payload ?? "");
    if (!code || !payload || payload.length > 64 * 1024) return fail(res, 400, "bad_pair");
    state.pairing[code] = { code, payload, expiresAt: Date.now() + 10 * 60 * 1000 };
    saveState();
    return json(res, { ok: true });
  }

  // POST /v1/pair/claim
  if (method === "POST" && pathname === "/v1/pair/claim") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const code = String(parsed.code ?? "").trim();
    const p = state.pairing[code];
    if (!p || p.expiresAt <= Date.now()) {
      delete state.pairing[code];
      saveState();
      return fail(res, 404, "not_found");
    }
    delete state.pairing[code];
    saveState();
    return json(res, { payload: p.payload });
  }

  // POST /v1/pair/saw, GET /v1/pair/saw, DELETE /v1/pair/saw
  if (method === "POST" && pathname === "/v1/pair/saw") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const host = String(parsed.host ?? "");
    const label = String(parsed.label ?? "").slice(0, 64);
    if (!/^[0-9a-f]{32}$/.test(host)) return fail(res, 400, "bad_host");
    const now = Date.now();
    state.sightings = state.sightings.filter((s) => !(s.host === host && s.scanner === me));
    state.sightings.push({ host, scanner: me, label, at: now, expiresAt: now + 10 * 60 * 1000 });
    saveState();
    wake(host);
    return json(res, { ok: true });
  }
  if (method === "GET" && pathname === "/v1/pair/saw") {
    const scanners = state.sightings
      .filter((s) => s.host === me && s.expiresAt > Date.now())
      .map((s) => ({ id: s.scanner, label: s.label, at: s.at }));
    return json(res, { scanners });
  }
  if (method === "DELETE" && pathname === "/v1/pair/saw") {
    state.sightings = state.sightings.filter((s) => s.host !== me && s.scanner !== me);
    saveState();
    return json(res, { ok: true });
  }

  // POST /v1/invites
  if (method === "POST" && pathname === "/v1/invites") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const kind = String(parsed.kind ?? "");
    const payload = String(parsed.payload ?? "");
    if (!payload || payload.length > 64 * 1024) return fail(res, 400, "bad_payload");
    let token, ttl;
    if (kind === "link") {
      token = crypto.randomBytes(24).toString("base64url");
      ttl = 24 * 60 * 60 * 1000;
    } else if (kind === "digits") {
      token = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
      ttl = 10 * 60 * 1000;
    } else {
      return fail(res, 400, "bad_kind");
    }
    const expiresAt = Date.now() + ttl;
    state.invites[token] = { token, kind, payload, expiresAt };
    saveState();
    const urlStr = `${inviteBaseUrl(req)}/i/${token}`;
    return json(res, { token, url: urlStr, expiresAt });
  }

  // POST /v1/invites/claim
  if (method === "POST" && pathname === "/v1/invites/claim") {
    const ip = String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? me);
    if (!allowRate("digits:" + ip, 5, 10 * 60 * 1000)) return fail(res, 429, "rate");
    if (!allowRate("digits-device:" + me, 5, 10 * 60 * 1000)) return fail(res, 429, "rate");
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const code = String(parsed.code ?? "").replace(/\s/g, "");
    if (!/^\d{6}$/.test(code)) return fail(res, 400, "bad_code");
    const inv = state.invites[code];
    if (!inv || inv.expiresAt <= Date.now() || inv.kind !== "digits") {
      delete state.invites[code];
      saveState();
      return fail(res, 404, "not_found");
    }
    delete state.invites[code];
    saveState();
    return json(res, { payload: inv.payload });
  }

  // GET /v1/messages
  if (method === "GET" && pathname === "/v1/messages") {
    const messages = state.messages
      .filter((m) => m.to === me)
      .map((m) => ({ id: m.id, from: m.from, payload: m.payload }));
    const receipts = state.receipts.filter((r) => r.to === me).map((r) => r.id);
    return json(res, { messages, receipts });
  }

  // POST /v1/messages
  if (method === "POST" && pathname === "/v1/messages") {
    if (bodyBuf.length > MAX_MESSAGE_BYTES) return fail(res, 413, "too_large");
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const id = String(parsed.id ?? "");
    const to = String(parsed.to ?? "");
    const payload = String(parsed.payload ?? "");
    if (!id || !/^[0-9a-f]{32}$/.test(to) || !payload) return fail(res, 400, "bad_message");
    if (!state.messages.some((m) => m.id === id && m.to === to)) {
      const now = Date.now();
      state.messages.push({ id, to, from: me, payload, createdAt: now, expiresAt: now + RETAIN_MS });
      saveState();
    }
    pushTo(to, { type: "message", id, from: me, payload });
    return json(res, { ok: true });
  }

  // POST /v1/ack
  if (method === "POST" && pathname === "/v1/ack") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    acknowledge(me, parsed.messages, parsed.blobs, parsed.receipts);
    return json(res, { ok: true });
  }

  // POST /v1/purge
  if (method === "POST" && pathname === "/v1/purge") {
    state.messages = state.messages.filter((m) => m.to !== me);
    state.receipts = state.receipts.filter((r) => r.to !== me);
    saveState();
    return json(res, { ok: true });
  }

  // POST /v1/purge-to
  if (method === "POST" && pathname === "/v1/purge-to") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const peer = String(parsed.peer ?? parsed.to ?? "");
    if (!/^[0-9a-f]{32}$/.test(peer)) return fail(res, 400, "bad_peer");
    state.messages = state.messages.filter((m) => !(m.from === me && m.to === peer));
    saveState();
    return json(res, { ok: true });
  }

  // POST /v1/unpair
  if (method === "POST" && pathname === "/v1/unpair") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const peer = String(parsed.peer ?? "");
    if (!/^[0-9a-f]{32}$/.test(peer)) return fail(res, 400, "bad_peer");
    state.messages = state.messages.filter((m) => !((m.from === me && m.to === peer) || (m.from === peer && m.to === me)));
    state.sightings = state.sightings.filter((s) => !((s.host === me && s.scanner === peer) || (s.host === peer && s.scanner === me)));
    saveState();
    return json(res, { ok: true });
  }

  // POST /v1/files
  if (method === "POST" && pathname === "/v1/files") {
    let parsed;
    try { parsed = JSON.parse(bodyBuf.toString("utf8")); } catch { return fail(res, 400, "bad_json"); }
    const id = String(parsed.id ?? "");
    const to = String(parsed.to ?? "");
    const size = Number(parsed.size ?? 0);
    const chunks = Number(parsed.chunks ?? 0);
    if (!/^[A-Za-z0-9_-]{8,80}$/.test(id)) return fail(res, 400, "bad_id");
    if (!/^[0-9a-f]{32}$/.test(to)) return fail(res, 400, "bad_recipient");
    if (!Number.isInteger(chunks) || chunks < 1 || chunks > 2000) return fail(res, 400, "bad_chunk");
    if (!Number.isFinite(size) || size <= 0 || size > MAX_FILE_BYTES) return fail(res, 409, "file_too_large");
    const now = Date.now();
    const plan = [];
    let remaining = size;
    for (let index = 0; index < chunks; index++) {
      const slice = Math.min(FILE_CHUNK_BYTES, remaining);
      remaining -= slice;
      state.files[`${id}:${index}`] = { fileId: id, idx: index, to, from: me, size: slice, expiresAt: now + RETAIN_MS };
      plan.push({ index, shard: "local" });
    }
    saveState();
    return json(res, { ok: true, chunks: plan });
  }

  // PUT/GET /v1/files/:id/:index
  const fileMatch = pathname.match(/^\/v1\/files\/([A-Za-z0-9_-]{8,80})\/(\d+)$/);
  if (fileMatch) {
    const [, fileId, idxStr] = fileMatch;
    const idx = Number(idxStr);
    const meta = state.files[`${fileId}:${idx}`];
    if (method === "PUT") {
      if (!meta || meta.from !== me) return fail(res, 404, "not_found");
      if (bodyBuf.length === 0 || bodyBuf.length > FILE_CHUNK_BYTES) return fail(res, 413, "too_large");
      fs.writeFileSync(path.join(FILE_DIR, `${fileId}_${idx}`), bodyBuf);
      return json(res, { ok: true });
    }
    if (method === "GET") {
      if (!meta || meta.to !== me) return fail(res, 404, "not_found");
      const p = path.join(FILE_DIR, `${fileId}_${idx}`);
      if (!fs.existsSync(p)) return fail(res, 404, "not_found");
      const data = fs.readFileSync(p);
      res.writeHead(200, { "content-type": "application/octet-stream", "content-length": data.length });
      return res.end(data);
    }
  }

  // PUT/GET /v1/blobs/:id/:index
  const blobMatch = pathname.match(/^\/v1\/blobs\/([a-zA-Z0-9_-]+)\/(\d+)$/);
  if (blobMatch) {
    const [, blobId, idxStr] = blobMatch;
    const idx = Number(idxStr);
    if (method === "PUT") {
      const to = String(req.headers["x-dyad-to"] ?? "");
      if (!/^[0-9a-f]{32}$/.test(to)) return fail(res, 400, "bad_recipient");
      if (bodyBuf.length === 0 || bodyBuf.length > MAX_BLOB_BYTES) return fail(res, 413, "too_large");
      state.blobs[`${blobId}:${idx}`] = { id: blobId, idx, to, from: me, size: bodyBuf.length, expiresAt: Date.now() + RETAIN_MS };
      fs.writeFileSync(path.join(BLOB_DIR, `${blobId}_${idx}`), bodyBuf);
      saveState();
      return json(res, { ok: true });
    }
    if (method === "GET") {
      const meta = state.blobs[`${blobId}:${idx}`];
      if (!meta || meta.to !== me) return fail(res, 404, "not_found");
      const p = path.join(BLOB_DIR, `${blobId}_${idx}`);
      if (!fs.existsSync(p)) return fail(res, 404, "not_found");
      const data = fs.readFileSync(p);
      res.writeHead(200, { "content-type": "application/octet-stream", "content-length": data.length });
      return res.end(data);
    }
  }

  return fail(res, 404, "not_found");
}

const server = TLS_CERT && TLS_KEY && fs.existsSync(TLS_CERT) && fs.existsSync(TLS_KEY)
  ? https.createServer({ cert: fs.readFileSync(TLS_CERT), key: fs.readFileSync(TLS_KEY) }, handleRequest)
  : http.createServer(handleRequest);

const wss = new WebSocketServer({ noServer: true });
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url ?? "/", `http://${req.headers.host || "localhost"}`);
  if (url.pathname !== "/v1/ws") { socket.destroy(); return; }
  wss.handleUpgrade(req, socket, head, (ws) => {
    let authedId = null;
    // Allow legacy query/header pre-auth for simple clients
    const preId = String(req.headers["x-dyad-id"] ?? url.searchParams.get("id") ?? "");
    if (/^[0-9a-f]{32}$/.test(preId) && state.devices[preId]) {
      authedId = preId;
      if (!sockets.has(authedId)) sockets.set(authedId, new Set());
      sockets.get(authedId).add(ws);
    }
    ws.on("message", (raw) => {
      const text = raw.toString("utf8");
      if (text === "ping") { try { ws.send("pong"); } catch {} return; }
      let msg;
      try { msg = JSON.parse(text); } catch { return; }
      if (msg.type === "auth") {
        const id = String(msg.routingId ?? "");
        const ts = Number(msg.timestamp ?? 0);
        const sig = String(msg.signature ?? "");
        const dev = state.devices[id];
        const emptyHash = crypto.createHash("sha256").update(Buffer.alloc(0)).digest("hex");
        if (!dev || Math.abs(Date.now() - ts) > 5 * 60 * 1000 || !verifyEd25519(dev.pub, sig, canonical(id, ts, "WS", "/v1/ws", emptyHash))) {
          try { ws.send(JSON.stringify({ type: "error", error: "Relay 401" })); } catch {}
          ws.close(4001, "unauthorized");
          return;
        }
        authedId = id;
        if (!sockets.has(authedId)) sockets.set(authedId, new Set());
        sockets.get(authedId).add(ws);
        try { ws.send(JSON.stringify({ type: "authed" })); } catch {}
        return;
      }
      if (!authedId) {
        try { ws.send(JSON.stringify({ type: "error", error: "Relay 401" })); } catch {}
        ws.close(4001, "unauthorized");
        return;
      }
      if (msg.type === "sync") {
        const messages = state.messages
          .filter((m) => m.to === authedId)
          .map((m) => ({ id: m.id, from: m.from, payload: m.payload, createdAt: m.createdAt }));
        const receipts = state.receipts.filter((r) => r.to === authedId).map((r) => r.id);
        try { ws.send(JSON.stringify({ type: "queued", messages, receipts })); } catch {}
      } else if (msg.type === "send") {
        const id = String(msg.id ?? "");
        const to = String(msg.to ?? "");
        const payload = String(msg.payload ?? "");
        if (!id || !/^[0-9a-f]{32}$/.test(to) || !payload) return;
        if (!state.messages.some((m) => m.id === id && m.to === to)) {
          const now = Date.now();
          state.messages.push({ id, to, from: authedId, payload, createdAt: now, expiresAt: now + RETAIN_MS });
          saveState();
        }
        try { ws.send(JSON.stringify({ type: "sent", id })); } catch {}
        pushTo(to, { type: "message", id, from: authedId, payload });
      } else if (msg.type === "ack") {
        acknowledge(authedId, msg.messages, msg.blobs, msg.receipts);
        try { ws.send(JSON.stringify({ type: "acked" })); } catch {}
      }
    });
    ws.on("close", () => { if (authedId) sockets.get(authedId)?.delete(ws); });
  });
});

server.listen(PORT, HOST, () => {
  console.log(`dyad-relay listening on ${TLS_CERT && TLS_KEY ? "https" : "http"}://${HOST}:${PORT} data=${DATA_DIR} retention=${RETENTION_DAYS}d maxFile=${MAX_FILE_MB}MB`);
});

// Optional Home Assistant Ingress admin listener (never exposed on main PORT)
const INGRESS_PORT = Number(process.env.INGRESS_PORT ?? 0);
const INGRESS_ALLOW_IP = process.env.INGRESS_ALLOW_IP ?? "172.30.32.2";

function normalizeIp(addr) {
  const s = String(addr ?? "");
  return s.startsWith("::ffff:") ? s.slice(7) : s;
}

function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function formatAge(ms) {
  if (ms == null || ms < 0) return "none";
  const mins = Math.floor(ms / 60_000);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 48) return `${hrs}h ${mins % 60}m`;
  return `${Math.floor(hrs / 24)}d ${hrs % 24}h`;
}

function diskUsage(dir) {
  let count = 0;
  let bytes = 0;
  try {
    for (const f of fs.readdirSync(dir)) {
      try {
        const st = fs.statSync(path.join(dir, f));
        if (st.isFile()) { count += 1; bytes += st.size; }
      } catch {}
    }
  } catch {}
  return { count, bytes };
}

function renderAdminHtml(notice = "") {
  const now = Date.now();
  const deviceIds = Object.keys(state.devices);
  const perRecipient = new Map();
  let oldestCreated = null;
  for (const m of state.messages) {
    const prefix = m.to.slice(0, 8);
    perRecipient.set(prefix, (perRecipient.get(prefix) ?? 0) + 1);
    if (oldestCreated == null || m.createdAt < oldestCreated) oldestCreated = m.createdAt;
  }
  const activeInvites = Object.values(state.invites).filter((i) => i.expiresAt > now).length;
  const expiredInvites = Object.values(state.invites).length - activeInvites;
  const blobDisk = diskUsage(BLOB_DIR);
  const fileDisk = diskUsage(FILE_DIR);
  const totalStorageBytes = blobDisk.bytes + fileDisk.bytes;
  const recipientRows = [...perRecipient.entries()]
    .map(([p, c]) => `<li><code>${escapeHtml(p)}…</code>: ${c} queued</li>`)
    .join("") || "<li>No queued messages</li>";
  const deviceRows = deviceIds
    .map((id) => {
      const prefix = id.slice(0, 8);
      return `<li><code>${escapeHtml(prefix)}…</code> <form method="post" action="./action" style="display:inline" onsubmit="return confirm('Remove device ${escapeHtml(prefix)}…? The phone will re-register automatically.')"><input type="hidden" name="action" value="remove_device"><input type="hidden" name="id" value="${escapeHtml(id)}"><button type="submit">Remove</button></form></li>`;
    })
    .join("") || "<li>No registered devices</li>";
  const noticeHtml = notice ? `<p class="note">${escapeHtml(notice)}</p>` : "";

  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dyad Relay Admin</title><style>
body{font-family:system-ui,sans-serif;background:#101410;color:#e7e1d5;max-width:44rem;margin:0 auto;padding:20px;line-height:1.45}
h1,h2{color:#d7a15e} .card{background:#181e18;border:1px solid #2b342b;border-radius:10px;padding:14px 16px;margin:14px 0}
.note{background:#233023;border-left:4px solid #7fb069;padding:10px 12px;border-radius:6px}
button{background:#d7a15e;color:#101410;border:0;border-radius:6px;padding:7px 12px;font-weight:600;cursor:pointer;margin:4px 4px 4px 0}
button.danger{background:#c95b48;color:#fff} input[type=number]{width:5rem;padding:5px;border-radius:5px;border:1px solid #3a463a;background:#101410;color:#e7e1d5}
code{background:#222a22;padding:2px 5px;border-radius:4px}
</style></head><body>
<h1>Dyad Relay Admin</h1>
${noticeHtml}
<div class="card">
<h2>Summary</h2>
<ul>
<li>Registered devices: <strong>${deviceIds.length}</strong></li>
<li>Queued messages: <strong>${state.messages.length}</strong> (oldest age: <strong>${formatAge(oldestCreated == null ? null : now - oldestCreated)}</strong>)</li>
<li>Pending receipts: <strong>${state.receipts.length}</strong></li>
<li>Invites: <strong>${activeInvites}</strong> active, <strong>${expiredInvites}</strong> expired</li>
<li>Blob/file storage: <strong>${blobDisk.count + fileDisk.count}</strong> files (${formatBytes(totalStorageBytes)})</li>
</ul>
<h3>Queued by recipient</h3>
<ul>${recipientRows}</ul>
</div>
<div class="card">
<h2>Maintenance</h2>
<form method="post" action="./action" onsubmit="return confirm('Clear queued messages older than the specified hours?')">
<input type="hidden" name="action" value="clear_older">
<label>Older than <input type="number" name="hours" value="24" min="0" max="8760"> hours</label>
<button type="submit">Clear stale messages</button>
</form>
<form method="post" action="./action" onsubmit="return confirm('Clear ALL queued messages and pending receipts?')">
<input type="hidden" name="action" value="clear_all_messages">
<button type="submit" class="danger">Clear ALL queued messages</button>
</form>
<form method="post" action="./action" onsubmit="return confirm('Clear expired invites and pairing entries?')">
<input type="hidden" name="action" value="clear_expired_invites">
<button type="submit">Clear expired invites</button>
</form>
<form method="post" action="./action" onsubmit="return confirm('Clear orphaned blob/file chunks on disk?')">
<input type="hidden" name="action" value="clear_orphaned_blobs">
<button type="submit">Clear orphaned file blobs</button>
</form>
<form method="post" action="./action" onsubmit="return confirm('Clear ALL queued messages, receipts, invites, pairing, and stored blobs/files?')">
<input type="hidden" name="action" value="clear_all_state">
<button type="submit" class="danger">Clear all queued state</button>
</form>
</div>
<div class="card">
<h2>Registered Devices</h2>
<ul>${deviceRows}</ul>
</div>
<p><a href="./" style="color:#d7a15e">Refresh</a></p>
</body></html>`;
}

function runAdminAction(action, params) {
  const now = Date.now();
  let removed = 0;
  let notice = "";
  if (action === "clear_older") {
    const hours = Math.max(0, Number(params.get("hours") ?? 24));
    const cutoff = now - hours * 3600 * 1000;
    const before = state.messages.length;
    state.messages = state.messages.filter((m) => m.createdAt >= cutoff);
    removed = before - state.messages.length;
    saveState();
    notice = `Cleared ${removed} message(s) older than ${hours}h.`;
  } else if (action === "clear_all_messages") {
    removed = state.messages.length;
    state.messages = [];
    state.receipts = [];
    saveState();
    notice = `Cleared all ${removed} queued message(s) and pending receipts.`;
  } else if (action === "clear_expired_invites") {
    for (const [k, inv] of Object.entries(state.invites)) {
      if (inv.expiresAt <= now) { delete state.invites[k]; removed += 1; }
    }
    for (const [k, p] of Object.entries(state.pairing)) {
      if (p.expiresAt <= now) { delete state.pairing[k]; removed += 1; }
    }
    saveState();
    notice = `Cleared ${removed} expired invite/pairing entry(ies).`;
  } else if (action === "clear_orphaned_blobs") {
    const validBlobs = new Set(Object.values(state.blobs).map((b) => `${b.id}_${b.idx}`));
    const validFiles = new Set(Object.values(state.files).map((f) => `${f.fileId}_${f.idx}`));
    for (const f of fs.readdirSync(BLOB_DIR)) {
      if (!validBlobs.has(f)) { try { fs.unlinkSync(path.join(BLOB_DIR, f)); removed += 1; } catch {} }
    }
    for (const f of fs.readdirSync(FILE_DIR)) {
      if (!validFiles.has(f)) { try { fs.unlinkSync(path.join(FILE_DIR, f)); removed += 1; } catch {} }
    }
    notice = `Cleared ${removed} orphaned blob/file chunk(s).`;
  } else if (action === "clear_all_state") {
    removed = state.messages.length;
    state.messages = [];
    state.receipts = [];
    state.blobs = {};
    state.files = {};
    state.invites = {};
    state.pairing = {};
    state.sightings = [];
    for (const dir of [BLOB_DIR, FILE_DIR]) {
      for (const f of fs.readdirSync(dir)) { try { fs.unlinkSync(path.join(dir, f)); } catch {} }
    }
    saveState();
    notice = `Cleared all queued state (${removed} message(s) and all blobs/files/invites).`;
  } else if (action === "remove_device") {
    const id = String(params.get("id") ?? "");
    if (id && state.devices[id]) {
      delete state.devices[id];
      removed = 1;
      saveState();
      notice = `Removed device ${id.slice(0, 8)}….`;
    } else {
      notice = "Device not found.";
    }
  } else {
    notice = "Unknown action.";
  }
  console.log(`admin action=${action} removed=${removed}`);
  return notice;
}

if (INGRESS_PORT > 0) {
  const ingressServer = http.createServer(async (req, res) => {
    const remoteIp = normalizeIp(req.socket.remoteAddress);
    if (remoteIp !== INGRESS_ALLOW_IP) {
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8" });
      return res.end("Forbidden: Home Assistant Ingress only");
    }
    const url = new URL(req.url ?? "/", "http://ingress.local");
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "")) {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      return res.end(renderAdminHtml());
    }
    if (req.method === "POST" && url.pathname.endsWith("/action")) {
      const bodyBuf = await readBody(req, 64 * 1024).catch(() => Buffer.alloc(0));
      const params = new URLSearchParams(bodyBuf.toString("utf8"));
      const notice = runAdminAction(String(params.get("action") ?? ""), params);
      res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
      return res.end(renderAdminHtml(notice));
    }
    res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    return res.end("Not found");
  });
  ingressServer.listen(INGRESS_PORT, "0.0.0.0", () => {
    console.log(`dyad-relay ingress admin listening on http://0.0.0.0:${INGRESS_PORT} allow=${INGRESS_ALLOW_IP}`);
  });
}
