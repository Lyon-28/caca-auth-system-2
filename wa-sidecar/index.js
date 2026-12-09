import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import express from "express";
import pino from "pino";
import makeWASocket, {
  Browsers,
  DisconnectReason,
  fetchLatestBaileysVersion,
  useMultiFileAuthState,
} from "@whiskeysockets/baileys";

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const TOKEN = process.env.WA_SIDECAR_TOKEN || "";
const AUTH_DIR = path.resolve(process.env.AUTH_DIR || "./auth");
const DAILY_LIMIT = Number(process.env.DAILY_LIMIT || process.env.WA_NUMBER_DAILY_LIMIT || 250);
const MIN_GAP_MS = Number(process.env.MIN_GAP_MS || 1500);
const MAX_TEXT = 1000;
const ID_PATTERN = /^[A-Za-z0-9_-]{1,40}$/;
const META_FILE = path.join(AUTH_DIR, "sessions.json");

if (TOKEN.length < 24) {
  console.error("WA_SIDECAR_TOKEN must be set to at least 24 characters");
  process.exit(1);
}

const log = pino({ level: process.env.LOG_LEVEL || "info" });
const baileysLog = pino({ level: "warn" });
const tokenDigest = crypto.createHash("sha256").update(TOKEN).digest();
const sessions = new Map();

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const today = () => new Date().toISOString().slice(0, 10);

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new HttpError(504, "send_timeout")), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function authorized(header) {
  const match = /^Bearer (.+)$/.exec(header || "");
  if (!match) return false;
  const digest = crypto.createHash("sha256").update(match[1]).digest();
  return crypto.timingSafeEqual(digest, tokenDigest);
}

function loadMeta() {
  try {
    const data = JSON.parse(fs.readFileSync(META_FILE, "utf8"));
    if (!Array.isArray(data)) return [];
    return data.filter((item) => item && ID_PATTERN.test(String(item.id)));
  } catch {
    return [];
  }
}

function saveMeta() {
  fs.mkdirSync(AUTH_DIR, { recursive: true });
  const items = [...sessions.values()].map((s) => ({ id: s.id, tenant_id: s.tenantId }));
  const temp = META_FILE + ".tmp";
  fs.writeFileSync(temp, JSON.stringify(items));
  fs.renameSync(temp, META_FILE);
}

function addSession(id, tenantId) {
  const s = {
    id,
    tenantId: tenantId || null,
    sock: null,
    state: "disconnected",
    qr: null,
    number: null,
    sent: 0,
    day: today(),
    attempts: 0,
    timer: null,
    starting: false,
    stopped: false,
    lastError: null,
    chain: Promise.resolve(),
  };
  sessions.set(id, s);
  return s;
}

function getSession(id) {
  const s = sessions.get(id);
  if (!s) throw new HttpError(404, "session_not_found");
  return s;
}

function resetDay(s) {
  const now = today();
  if (s.day !== now) {
    s.day = now;
    s.sent = 0;
  }
}

function publicStatus(s) {
  if (s.state === "blocked") return "blocked";
  if (s.state !== "open") return "disconnected";
  resetDay(s);
  if (DAILY_LIMIT > 0 && s.sent >= DAILY_LIMIT) return "limited";
  return "healthy";
}

function describe(s) {
  resetDay(s);
  return {
    id: s.id,
    status: publicStatus(s),
    state: s.state,
    tenant_id: s.tenantId,
    number: s.number,
    sent_today: s.sent,
    daily_limit: DAILY_LIMIT,
    last_error: s.lastError,
  };
}

function clearAuth(id) {
  fs.rmSync(path.join(AUTH_DIR, id), { recursive: true, force: true });
}

function scheduleReconnect(id) {
  const s = sessions.get(id);
  if (!s || s.timer || s.stopped) return;
  s.attempts += 1;
  const delay = Math.min(60000, 2000 * 2 ** Math.min(s.attempts, 6));
  s.timer = setTimeout(() => {
    s.timer = null;
    startSession(id);
  }, delay);
}

function onConnection(id, sock, update) {
  const s = sessions.get(id);
  if (!s || s.sock !== sock) return;
  const { connection, lastDisconnect, qr } = update;
  if (qr) {
    s.qr = qr;
    s.state = "qr";
  }
  if (connection === "open") {
    s.state = "open";
    s.qr = null;
    s.attempts = 0;
    s.lastError = null;
    s.number = String((sock.user && sock.user.id) || "").split(":")[0].split("@")[0] || null;
    log.info({ session: id }, "session connected");
  }
  if (connection === "close") {
    const error = lastDisconnect && lastDisconnect.error;
    const code = error && error.output ? error.output.statusCode : undefined;
    s.sock = null;
    s.qr = null;
    s.lastError = error && error.message ? String(error.message).slice(0, 120) : null;
    if (code === DisconnectReason.loggedOut || code === DisconnectReason.forbidden) {
      s.state = "blocked";
      if (code === DisconnectReason.loggedOut) clearAuth(id);
      log.warn({ session: id, code }, "session blocked");
      return;
    }
    s.state = "disconnected";
    log.warn({ session: id, code }, "session disconnected");
    scheduleReconnect(id);
  }
}

async function startSession(id) {
  const s = sessions.get(id);
  if (!s || s.starting || s.stopped || s.sock) return;
  s.starting = true;
  try {
    const dir = path.join(AUTH_DIR, id);
    fs.mkdirSync(dir, { recursive: true });
    const { state, saveCreds } = await useMultiFileAuthState(dir);
    const latest = await fetchLatestBaileysVersion().catch(() => ({}));
    const sock = makeWASocket({
      ...(latest.version ? { version: latest.version } : {}),
      auth: state,
      logger: baileysLog,
      browser: Browsers.ubuntu("Chrome"),
      printQRInTerminal: false,
      markOnlineOnConnect: false,
      syncFullHistory: false,
      generateHighQualityLinkPreview: false,
    });
    s.sock = sock;
    s.state = "connecting";
    sock.ev.on("creds.update", saveCreds);
    sock.ev.on("connection.update", (update) => onConnection(id, sock, update));
  } catch (error) {
    s.lastError = String(error && error.message ? error.message : error).slice(0, 120);
    s.state = "disconnected";
    s.sock = null;
    log.error({ session: id, err: s.lastError }, "session start failed");
    scheduleReconnect(id);
  } finally {
    s.starting = false;
  }
}

function stopSession(s) {
  s.stopped = true;
  if (s.timer) {
    clearTimeout(s.timer);
    s.timer = null;
  }
  const sock = s.sock;
  s.sock = null;
  if (sock) {
    try {
      sock.end(undefined);
    } catch {
      return;
    }
  }
}

function enqueue(s, task) {
  const run = s.chain.then(task);
  s.chain = run.catch(() => undefined).then(() => sleep(MIN_GAP_MS));
  return run;
}

async function deliver(s, digits, text) {
  if (!s.sock) throw new HttpError(503, "session_unavailable");
  const lookup = await s.sock.onWhatsApp(digits);
  const entry = Array.isArray(lookup) ? lookup[0] : null;
  if (!entry || !entry.exists) throw new HttpError(404, "not_on_whatsapp");
  const jid = entry.jid;
  await s.sock.presenceSubscribe(jid);
  await sleep(300 + Math.floor(Math.random() * 500));
  await s.sock.sendPresenceUpdate("composing", jid);
  await sleep(600 + Math.floor(Math.random() * 900));
  await s.sock.sendPresenceUpdate("paused", jid);
  const sent = await s.sock.sendMessage(jid, { text });
  return sent && sent.key ? sent.key.id : null;
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res)).catch(next);

const app = express();
app.disable("x-powered-by");

app.get("/health", (req, res) => {
  const all = [...sessions.values()];
  res.json({
    ok: true,
    sessions: { total: all.length, healthy: all.filter((s) => publicStatus(s) === "healthy").length },
  });
});

app.use((req, res, next) => {
  if (!authorized(req.headers.authorization)) return res.status(401).json({ error: "unauthorized" });
  return next();
});
app.use(express.json({ limit: "16kb" }));

app.get("/sessions", (req, res) => {
  res.json({ sessions: [...sessions.values()].map(describe) });
});

app.post(
  "/sessions",
  wrap(async (req, res) => {
    const body = req.body || {};
    const id = String(body.id || "");
    if (!ID_PATTERN.test(id)) throw new HttpError(400, "invalid_id");
    if (sessions.has(id)) throw new HttpError(409, "session_exists");
    let tenantId = null;
    if (body.tenant_id !== undefined && body.tenant_id !== null) {
      tenantId = String(body.tenant_id);
      if (tenantId.length > 64) throw new HttpError(400, "invalid_tenant_id");
    }
    const s = addSession(id, tenantId);
    saveMeta();
    startSession(id);
    res.status(201).json({ session: describe(s) });
  }),
);

app.get(
  "/sessions/:id/qr",
  wrap(async (req, res) => {
    const s = getSession(req.params.id);
    res.json({ state: s.state, qr: s.qr });
  }),
);

app.post(
  "/sessions/:id/pair",
  wrap(async (req, res) => {
    const s = getSession(req.params.id);
    const phone = String((req.body && req.body.phone) || "").replace(/\D/g, "");
    if (phone.length < 8 || phone.length > 15) throw new HttpError(400, "invalid_phone");
    if (!s.sock || s.sock.authState.creds.registered) throw new HttpError(409, "pairing_unavailable");
    let code;
    try {
      code = await withTimeout(s.sock.requestPairingCode(phone), 20000);
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(502, "pairing_failed");
    }
    res.json({ code });
  }),
);

app.post(
  "/sessions/:id/restart",
  wrap(async (req, res) => {
    const s = getSession(req.params.id);
    stopSession(s);
    clearAuth(s.id);
    s.stopped = false;
    s.state = "disconnected";
    s.attempts = 0;
    s.qr = null;
    s.lastError = null;
    startSession(s.id);
    res.json({ session: describe(s) });
  }),
);

app.delete(
  "/sessions/:id",
  wrap(async (req, res) => {
    const s = getSession(req.params.id);
    if (s.sock) {
      try {
        await withTimeout(s.sock.logout(), 8000);
      } catch {
        log.warn({ session: s.id }, "logout failed");
      }
    }
    stopSession(s);
    sessions.delete(s.id);
    clearAuth(s.id);
    saveMeta();
    res.json({ removed: true });
  }),
);

app.post(
  "/send",
  wrap(async (req, res) => {
    const body = req.body || {};
    const { session, to, text } = body;
    if (typeof session !== "string" || typeof to !== "string" || typeof text !== "string") {
      throw new HttpError(400, "invalid_request");
    }
    if (!text || text.length > MAX_TEXT) throw new HttpError(400, "invalid_text");
    const digits = to.replace(/\D/g, "");
    if (digits.length < 8 || digits.length > 15) throw new HttpError(400, "invalid_recipient");
    const s = getSession(session);
    const status = publicStatus(s);
    if (status === "limited") throw new HttpError(429, "daily_limit_reached");
    if (status !== "healthy") throw new HttpError(503, "session_unavailable");
    s.sent += 1;
    try {
      const id = await withTimeout(
        enqueue(s, () => deliver(s, digits, text)),
        45000,
      );
      res.json({ sent: true, id });
    } catch (error) {
      s.sent = Math.max(0, s.sent - 1);
      if (error instanceof HttpError) throw error;
      s.lastError = String(error && error.message ? error.message : error).slice(0, 120);
      log.error({ session: s.id, err: s.lastError }, "send failed");
      throw new HttpError(502, "send_failed");
    }
  }),
);

app.use((req, res) => {
  res.status(404).json({ error: "not_found" });
});

app.use((err, req, res, next) => {
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.code });
  if (err && err.type === "entity.parse.failed") return res.status(400).json({ error: "invalid_json" });
  if (err && err.type === "entity.too.large") return res.status(413).json({ error: "payload_too_large" });
  log.error({ err }, "unhandled error");
  return res.status(500).json({ error: "internal_error" });
});

fs.mkdirSync(AUTH_DIR, { recursive: true });
for (const item of loadMeta()) addSession(String(item.id), item.tenant_id || null);
for (const raw of (process.env.WA_SESSIONS || "").split(",")) {
  const id = raw.trim();
  if (id && ID_PATTERN.test(id) && !sessions.has(id)) addSession(id, null);
}
saveMeta();

const server = app.listen(PORT, HOST, () => {
  log.info({ port: PORT, sessions: sessions.size }, "wa-sidecar listening");
});

let delay = 0;
for (const id of sessions.keys()) {
  setTimeout(() => startSession(id), delay);
  delay += 1500;
}

function shutdown() {
  log.info("shutting down");
  for (const s of sessions.values()) stopSession(s);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
process.on("unhandledRejection", (reason) => {
  log.error({ reason: String(reason) }, "unhandled rejection");
});