"use strict";
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const webpush = require("web-push");
const net = require("node:net");
const fs = require("fs/promises");
const path = require("path");
const {
  parseBackupKey, appendAuditLog, encryptBackup, decryptBackup, unlinkKey, isVpnOrProxyResult,
  AUTO_SITE_BAN_DURATION_MS, isActiveSiteBan, isSiteBanMatch, shouldAutoBanVisitor
} = require("./security-utils");

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || "";
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const ADMIN_PASSWORD_HASH = bcrypt.hash(ADMIN_PASSWORD, 10);
// Dedicated credentials for the Telegram bot. They are independent of the
// dashboard password so changing the human admin password cannot break the bot.
const HAX_BOT_ADMIN_USERNAME = String(process.env.HAX_BOT_ADMIN_USERNAME || "").trim();
const HAX_BOT_ADMIN_PASSWORD = process.env.HAX_BOT_ADMIN_PASSWORD || "";
const HAX_BOT_ADMIN_PASSWORD_HASH = HAX_BOT_ADMIN_PASSWORD
  ? bcrypt.hash(HAX_BOT_ADMIN_PASSWORD, 10)
  : Promise.resolve("");
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data", "store.json");
const PUBLIC_DIR = path.join(__dirname, "public");
const BACKUP_DIR = path.join(path.dirname(DATA_FILE), "backups");
const BACKUP_RETENTION = 30;
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || "";
const TELEGRAM_CHAT_IDS = process.env.TELEGRAM_CHAT_IDS || "";
const telegramCooldowns = new Map();
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "").split(",").map(v => v.trim()).filter(Boolean);
const SUBSCRIPTION_INTERNAL_SECRET = process.env.SUBSCRIPTION_INTERNAL_SECRET || "";
const BOT_STORAGE_SECRET = process.env.BOT_STORAGE_SECRET || "";
const BOT_STORAGE_FILE = path.join(path.dirname(DATA_FILE), "hax_bot_storage.json");
const BOT_STORAGE_MAX_BYTES = 8 * 1024 * 1024;
const SUBSCRIPTION_PUBLIC_BASE_URL = String(process.env.SUBSCRIPTION_PUBLIC_BASE_URL || "").replace(/\/+$/, "");
const HAX_SITE_PROXY_SECRET = process.env.HAX_SITE_PROXY_SECRET || "";
const HAPP_SITE_GATEWAY_SECRET = String(process.env.HAPP_SITE_GATEWAY_SECRET || "").trim();
const SUBSCRIPTION_CONFIG_FILE = process.env.SUBSCRIPTION_CONFIG_FILE || "7WAY.json";
const GITHUB_CONFIG_TOKEN = process.env.GITHUB_CONFIG_TOKEN || "";
const SUBSCRIPTION_CONFIG_GITHUB_REPO = "Nacer-22/HAX_NON_ROOT";
const SUBSCRIPTION_CONFIG_GITHUB_PATH = "7WAY.json";
const SUBSCRIPTION_CONFIG_GITHUB_BRANCH = "main";
const SUBSCRIPTION_CONFIG_MAX_BYTES = 4 * 1024 * 1024;
const SUBSCRIPTION_CONFIG_BACKUP_DIR = path.join(path.dirname(DATA_FILE), "subscription-config-backups");
const SUBSCRIPTION_CONFIG_ACTIVE_DIR = path.join(path.dirname(DATA_FILE), "subscription-active");
const SUBSCRIPTION_CONFIG_ACTIVE_FILE = path.join(SUBSCRIPTION_CONFIG_ACTIVE_DIR, "7WAY.json");

const OFFERWALLME_PUBLIC_API_KEY = process.env.OFFERWALLME_PUBLIC_API_KEY || "";
const OFFERWALLME_PRIVATE_SECRET = process.env.OFFERWALLME_PRIVATE_SECRET || "";
const OFFERWALLME_BEARER_TOKEN = process.env.OFFERWALLME_BEARER_TOKEN || "";
const OFFERWALLME_DEFAULT_COUNTRY = String(process.env.OFFERWALLME_DEFAULT_COUNTRY || "DZ").toUpperCase();

const PUSH_VAPID_PUBLIC_KEY = String(process.env.HAX_PUSH_VAPID_PUBLIC_KEY || "").trim();
const PUSH_VAPID_PRIVATE_KEY = String(process.env.HAX_PUSH_VAPID_PRIVATE_KEY || "").trim();
const PUSH_REMINDER_WINDOW_MS = 60 * 60 * 1000;
const PUSH_REMINDER_REPEAT_MS = 15 * 60 * 1000;
let pushNotificationsReady = false;


if (JWT_SECRET.length < 48) {
  console.error("JWT_SECRET must contain at least 48 random characters.");
  process.exit(1);
}
if (!ADMIN_USERNAME || ADMIN_PASSWORD.length < 14) {
  console.error("Set ADMIN_USERNAME and an ADMIN_PASSWORD of at least 14 characters.");
  process.exit(1);
}
if ((Boolean(HAX_BOT_ADMIN_USERNAME) !== Boolean(HAX_BOT_ADMIN_PASSWORD)) ||
    (HAX_BOT_ADMIN_PASSWORD && HAX_BOT_ADMIN_PASSWORD.length < 32)) {
  console.error("HAX_BOT_ADMIN_USERNAME and HAX_BOT_ADMIN_PASSWORD must both be set; the password must be at least 32 characters.");
  process.exit(1);
}
if (Buffer.byteLength(SUBSCRIPTION_INTERNAL_SECRET, "utf8") < 48) {
  console.error("SUBSCRIPTION_INTERNAL_SECRET must contain at least 48 characters.");
  process.exit(1);
}
try {
  const subscriptionBase = new URL(SUBSCRIPTION_PUBLIC_BASE_URL);
  if (subscriptionBase.protocol !== "https:") throw new Error("HTTPS is required.");
} catch {
  console.error("SUBSCRIPTION_PUBLIC_BASE_URL must be a valid HTTPS URL.");
  process.exit(1);
}

app.use(helmet());

function botStorageAuth(req, res, next) {
  const actual = Buffer.from(String(req.get("x-hax-bot-storage-secret") || ""), "utf8");
  const expected = Buffer.from(BOT_STORAGE_SECRET, "utf8");
  if (expected.length < 48 || actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  return next();
}

// Authenticate before parsing the larger private storage payload.
app.use("/api/private/bot-storage", botStorageAuth, express.json({ limit: "8mb", strict: true }));
if (!allowedOrigins.length) {
  console.error("ALLOWED_ORIGINS must contain the exact trusted front-end origins.");
  process.exit(1);
}
const normalizeOrigin = value => {
  try {
    const parsed = new URL(String(value));
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.origin : "";
  } catch {
    return "";
  }
};
const websiteOrigins = [
  "https://haxnonroot.rf.gd",
  "https://www.haxnonroot.rf.gd",
  "https://haxnonroot.pages.dev",
  "https://nacer-22.github.io",
  "https://haxreseller-production.up.railway.app",
  "https://haxpassword-production.up.railway.app"
];
const directWebsiteOrigins = new Set(websiteOrigins.map(normalizeOrigin).filter(Boolean));
const trustedOrigins = new Set([...allowedOrigins, ...websiteOrigins].map(normalizeOrigin).filter(Boolean));

function isTrustedDirectWebsiteRequest(req) {
  const origin = normalizeOrigin(req.get("origin") || "");
  const visitorId = String(req.get("x-hax-visitor-id") || "").trim();
  return directWebsiteOrigins.has(origin) && /^[A-Za-z0-9_-]{16,128}$/.test(visitorId);
}

app.use(cors({
  origin(origin, callback) {
    if (!origin || trustedOrigins.has(normalizeOrigin(origin))) return callback(null, true);
    console.warn("[CORS] Blocked origin:", String(origin).slice(0, 200));
    return callback(new Error("Origin is not allowed by CORS."));
  },
  methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "X-Hax-Visitor-ID"],
  maxAge: 600,
  optionsSuccessStatus: 204
}));
app.use(express.json({ limit: "20kb", strict: true }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

const clientRateLimitKey = req => crypto.createHash("sha256")
  .update(requestClientIp(req) || req.ip || "unknown")
  .digest("hex").slice(0, 32);

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  // Public heartbeat/visit traffic has dedicated limits below; it must not
  // consume the same quota used by key validation and account operations.
  keyGenerator: clientRateLimitKey,
  skip: req => req.path === "/health" ||
    req.path === "/public/maintenance" ||
    req.path === "/public/site/visit" ||
    req.path.startsWith("/private/subscription/") ||
    req.path.startsWith("/private/subscription-config/") ||
    req.path.startsWith("/private/bot-storage"),
  message: { error: "طلبات كثيرة من هذا الاتصال. حاول بعد قليل." }
});
app.use("/api", apiLimiter);

const publicMaintenanceLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  limit: 300,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  keyGenerator: clientRateLimitKey,
  message: { error: "طلبات حالة الموقع كثيرة من هذه الشبكة. حاول بعد قليل." }
});

const publicSiteVisitLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  limit: 120,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  keyGenerator: clientRateLimitKey,
  message: { error: "طلبات تسجيل الزيارة كثيرة من هذه الشبكة. حاول بعد قليل." }
});
app.use("/api", (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  res.setHeader("Pragma", "no-cache");
  next();
});

let botStorageQueue = Promise.resolve();

async function readBotStorageFile() {
  try {
    const raw = await fs.readFile(BOT_STORAGE_FILE, "utf8");
    const data = JSON.parse(raw);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      throw new Error("Bot storage root must be a JSON object.");
    }
    return data;
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

async function writeBotStorageFile(raw) {
  await fs.mkdir(path.dirname(BOT_STORAGE_FILE), { recursive: true });

  // Keep the previous valid bytes as a local recovery copy on the larger volume.
  try {
    const previous = await fs.readFile(BOT_STORAGE_FILE);
    const backupTemp = BOT_STORAGE_FILE + ".bak.tmp";
    await fs.writeFile(backupTemp, previous, { mode: 0o600 });
    await fs.rename(backupTemp, BOT_STORAGE_FILE + ".bak");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  const temp = BOT_STORAGE_FILE + "." + crypto.randomBytes(5).toString("hex") + ".tmp";
  try {
    await fs.writeFile(temp, raw, { encoding: "utf8", mode: 0o600, flag: "wx" });
    await fs.rename(temp, BOT_STORAGE_FILE);
  } catch (error) {
    await fs.unlink(temp).catch(() => {});
    throw error;
  }
}

app.get("/api/private/bot-storage", async (_req, res) => {
  try {
    const data = await readBotStorageFile();
    return res.json({ exists: Boolean(data), data });
  } catch (error) {
    console.error("[BOT_STORAGE] Read failed:", error.message);
    return res.status(500).json({ error: "Bot storage could not be read." });
  }
});

app.put("/api/private/bot-storage", async (req, res) => {
  const data = req.body && req.body.data;
  const isObject = value => value && typeof value === "object" && !Array.isArray(value);
  if (!isObject(data) || !isObject(data.users) || !isObject(data.products) ||
      !isObject(data.gifts) || !isObject(data.settings) || !isObject(data.stats)) {
    return res.status(400).json({ error: "Invalid bot storage document." });
  }

  const raw = JSON.stringify(data, null, 2);
  const sizeBytes = Buffer.byteLength(raw, "utf8");
  if (sizeBytes > BOT_STORAGE_MAX_BYTES) {
    return res.status(413).json({ error: "Bot storage document is too large." });
  }

  const task = botStorageQueue.then(() => writeBotStorageFile(raw));
  botStorageQueue = task.catch(() => {});
  try {
    await task;
    return res.json({ ok: true, sizeBytes, updatedAt: new Date().toISOString() });
  } catch (error) {
    console.error("[BOT_STORAGE] Write failed:", error.message);
    return res.status(500).json({ error: "Bot storage could not be saved." });
  }
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "محاولات كثيرة. حاول مرة أخرى بعد قليل." }
});

const MAX_KEY_DURATION_MS = 365 * 24 * 60 * 60 * 1000;
function getDurationInfo(value) {
  const durationMs = Number(value);
  if (!Number.isSafeInteger(durationMs) || durationMs < 1000 || durationMs > MAX_KEY_DURATION_MS) return null;
  const units = [[86400000, "يوم"], [3600000, "ساعة"], [60000, "دقيقة"], [1000, "ثانية"]];
  const [unitMs, unitLabel] = units.find(([size]) => durationMs % size === 0) || units[3];
  return { durationMs, label: (durationMs / unitMs) + " " + unitLabel };
}

const defaultSettings = () => ({ basePrice: 1, maintenance: { client: false, reseller: false, clientStartedAt: null }, adminPasswordHash: "", adminSessionVersion: 0, adminPasswordChangedAt: null });
const emptyStore = () => ({ resellers: [], keys: [], happSiteKeys: [], activations: [], claimSessions: [], offerwallTransactions: [], auditLogs: [], siteVisitors: [], siteBans: [], securityAttacks: [], settings: defaultSettings(), createdAt: new Date().toISOString() });
let queue = Promise.resolve();

async function readStore() {
  try {
    const raw = await fs.readFile(DATA_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return {
      resellers: Array.isArray(parsed.resellers) ? parsed.resellers : [],
      keys: Array.isArray(parsed.keys) ? parsed.keys : [],
      // Separate product namespace: HAPP decoder access codes never enter reseller/HAX keys.
      happSiteKeys: Array.isArray(parsed.happSiteKeys) ? parsed.happSiteKeys : [],
      activations: Array.isArray(parsed.activations) ? parsed.activations : [],
      claimSessions: Array.isArray(parsed.claimSessions) ? parsed.claimSessions : [],
      offerwallTransactions: Array.isArray(parsed.offerwallTransactions) ? parsed.offerwallTransactions : [],
      auditLogs: Array.isArray(parsed.auditLogs) ? parsed.auditLogs.slice(-10000) : [],
      siteVisitors: Array.isArray(parsed.siteVisitors) ? parsed.siteVisitors.slice(0, 10000) : [],
      siteBans: Array.isArray(parsed.siteBans) ? parsed.siteBans.slice(0, 5000) : [],
      securityAttacks: Array.isArray(parsed.securityAttacks) ? parsed.securityAttacks.slice(0, 20000) : [],
      settings: (() => {
        const saved = parsed.settings && typeof parsed.settings === "object" ? parsed.settings : {};
        const maintenance = saved.maintenance && typeof saved.maintenance === "object" ? saved.maintenance : {};
        const basePrice = Number(saved.basePrice);
        const sessionVersion = Number(saved.adminSessionVersion);
        return {
          basePrice: Number.isFinite(basePrice) && basePrice >= 0 ? basePrice : 1,
          maintenance: { client: maintenance.client === true, reseller: maintenance.reseller === true, clientStartedAt: typeof maintenance.clientStartedAt === "string" ? maintenance.clientStartedAt : null },
          adminPasswordHash: typeof saved.adminPasswordHash === "string" ? saved.adminPasswordHash : "",
          adminSessionVersion: Number.isSafeInteger(sessionVersion) && sessionVersion >= 0 ? sessionVersion : 0,
          adminPasswordChangedAt: saved.adminPasswordChangedAt || null
        };
      })(),
      createdAt: parsed.createdAt || new Date().toISOString()
    };
  } catch (error) {
    if (error.code === "ENOENT") return emptyStore();
    throw error;
  }
}

async function writeStore(data) {
  await fs.mkdir(path.dirname(DATA_FILE), { recursive: true });
  const temp = DATA_FILE + "." + crypto.randomBytes(5).toString("hex") + ".tmp";
  await fs.writeFile(temp, JSON.stringify(data, null, 2), { encoding: "utf8", mode: 0o600 });
  await fs.rename(temp, DATA_FILE);
}

function mutateStore(operation) {
  const task = queue.then(async () => {
    const store = await readStore();
    const result = await operation(store);
    await writeStore(store);
    return result;
  });
  queue = task.catch(() => {});
  return task;
}

const sha256 = value => crypto.createHash("sha256").update(String(value)).digest("hex");
const newId = () => crypto.randomUUID();
const newCode = prefix => prefix + "-" + crypto.randomBytes(9).toString("hex").toUpperCase();
const newLicenseCode = () => { const raw = crypto.randomBytes(12).toString("hex").toUpperCase(); return `Nacer-${raw.slice(0, 8)}_${raw.slice(8, 16)}-${raw.slice(16, 24)}`; };
const normalizeLicenseCode = value => String(value || "").normalize("NFKC").replace(/[\u200B-\u200D\uFEFF]/g, "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
const isSupportedLicenseCode = value => /^NACER(?:[A-F0-9]{12}|[A-F0-9]{24})$/.test(value) || /^HAXK[A-F0-9]{18}$/.test(value);

// HAPP REDLINE site-only access codes. These are stored as hashes and are not
// mixed into `store.keys`, so reseller endpoints and existing HAX products never see them.
const HAPP_SITE_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function newHappSiteCode() {
  let raw = "";
  while (raw.length < 8) {
    const byte = crypto.randomBytes(1)[0];
    if (byte < 256 - (256 % HAPP_SITE_CODE_ALPHABET.length)) raw += HAPP_SITE_CODE_ALPHABET[byte % HAPP_SITE_CODE_ALPHABET.length];
  }
  return "HAX-" + raw.slice(0, 4) + "-" + raw.slice(4);
}
const normalizeHappSiteCode = value => String(value || "").normalize("NFKC").trim().toUpperCase();
const isHappSiteCode = value => /^HAX-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(value);
// A server-secret HMAC prevents offline guessing from a copied data file.
const happSiteCodeHash = value => crypto.createHmac("sha256", JWT_SECRET).update(String(value)).digest("hex");
function happSiteGatewayAuth(req, res, next) {
  if (HAPP_SITE_GATEWAY_SECRET.length < 48) {
    return res.status(503).json({ error: "HAPP site gateway is not configured." });
  }
  const actual = Buffer.from(String(req.get("x-happ-site-gateway-secret") || ""), "utf8");
  const expected = Buffer.from(HAPP_SITE_GATEWAY_SECRET, "utf8");
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    return res.status(404).json({ error: "Not found" });
  }
  return next();
}

const SUPPORTED_SUBSCRIPTION_FILES = new Set(["7WAY.json", "Nacer.json", "Subscrip.json", "subscription.json"]);
const SUBSCRIPTION_TOKEN_KEY = crypto.createHash("sha256").update(SUBSCRIPTION_INTERNAL_SECRET, "utf8").digest();

function encryptStoredSubscriptionToken(token) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", SUBSCRIPTION_TOKEN_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return [iv.toString("base64url"), cipher.getAuthTag().toString("base64url"), encrypted.toString("base64url")].join(".");
}

function decryptStoredSubscriptionToken(value) {
  const parts = String(value || "").split(".");
  if (parts.length !== 3) throw new Error("Invalid stored subscription token.");
  const iv = Buffer.from(parts[0], "base64url");
  const tag = Buffer.from(parts[1], "base64url");
  const encrypted = Buffer.from(parts[2], "base64url");
  if (iv.length !== 12 || tag.length !== 16 || !encrypted.length) throw new Error("Invalid stored subscription token.");
  const decipher = crypto.createDecipheriv("aes-256-gcm", SUBSCRIPTION_TOKEN_KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString("utf8");
}

function getOrCreateSubscriptionToken(activation) {
  if (activation.subscriptionTokenHash && activation.subscriptionTokenCipher) {
    try {
      const token = decryptStoredSubscriptionToken(activation.subscriptionTokenCipher);
      if (/^[A-Za-z0-9_-]{43}$/.test(token) && sha256(token) === activation.subscriptionTokenHash) return token;
    } catch {}
  }
  const token = crypto.randomBytes(32).toString("base64url");
  activation.subscriptionTokenHash = sha256(token);
  activation.subscriptionTokenCipher = encryptStoredSubscriptionToken(token);
  delete activation.happUrlEncrypted;
  return token;
}

function suppliedSubscriptionSecretMatches(value) {
  const actual = Buffer.from(String(value || ""), "utf8");
  const expected = Buffer.from(SUBSCRIPTION_INTERNAL_SECRET, "utf8");
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

async function createHappEncryptedLink(subscriptionUrl) {
  const response = await fetch("https://crypto.happ.su/api-v2.php", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "application/json, text/plain" },
    body: JSON.stringify({ url: subscriptionUrl }),
    signal: AbortSignal.timeout(15000)
  });
  const body = await response.text();
  if (!response.ok) throw new Error("Happ encryption API returned HTTP " + response.status);
  let candidates = [body.trim()];
  try {
    const parsed = JSON.parse(body);
    const collect = value => {
      if (typeof value === "string") candidates.push(value.trim());
      else if (Array.isArray(value)) value.forEach(collect);
      else if (value && typeof value === "object") Object.values(value).forEach(collect);
    };
    collect(parsed);
  } catch {}
  const link = candidates.find(value => /^happ:\/\/crypt5\//.test(value));
  if (!link) throw new Error("Happ encryption API did not return a crypt5 link.");
  return link;
}
const cleanLabel = value => String(value || "").trim().replace(/[<>]/g, "").slice(0, 60);

function issueToken(subject, role, sessionVersion = 0) {
  return jwt.sign({ sub: subject, role, ...(role === "admin" ? { sessionVersion } : {}) }, JWT_SECRET, { algorithm: "HS256", expiresIn: "8h", issuer: "hax-reseller" });
}

function requireAuth(role) {
  return async (req, res, next) => {
    try {
      const header = req.headers.authorization || "";
      const token = header.startsWith("Bearer ") ? header.slice(7) : "";
      if (!token) return res.status(401).json({ error: "يلزم تسجيل الدخول." });
      const payload = jwt.verify(token, JWT_SECRET, { issuer: "hax-reseller", algorithms: ["HS256"] });
      if (payload.role !== role) return res.status(403).json({ error: "ليس لديك صلاحية لهذا الإجراء." });
      if (role === "reseller") {
        const store = await readStore();
        if (store.settings.maintenance.reseller) return res.status(503).json({ error: "لوحة الموزعين تحت الصيانة حالياً." });
        const reseller = store.resellers.find(item => item.id === payload.sub);
        if (!reseller) return res.status(401).json({ error: "حساب الموزع غير موجود أو تم حذفه." });
        req.reseller = reseller;
      } else if (role === "admin") {
        const store = await readStore();
        if (Number(payload.sessionVersion || 0) !== Number(store.settings.adminSessionVersion || 0)) {
          return res.status(401).json({ error: "تم إبطال هذه الجلسة. سجّل الدخول مجدداً." });
        }
      }
      req.auth = payload;
      next();
    } catch {
      return res.status(401).json({ error: "انتهت الجلسة. سجّل الدخول مجدداً." });
    }
  };
}


const backupEncryptionKey = () => parseBackupKey(process.env.BACKUP_ENCRYPTION_KEY);
function validTelegramChatId(value) {
  const s = String(value || "").trim();
  const digits = s.startsWith("-") ? s.slice(1) : s;
  return digits.length > 0 && Array.from(digits).every(ch => ch >= "0" && ch <= "9");
}
function isSafeBackupId(value) {
  const id = String(value || "");
  return path.basename(id) === id && id.endsWith(".json.gz.enc") &&
    (id.startsWith("hax-daily-backup-") || id.startsWith("hax-manual-backup-") || id.startsWith("hax-pre-restore-backup-")) &&
    Array.from(id).every(ch => /[A-Za-z0-9_.-]/.test(ch));
}
const telegramConfigured = () =>
  Boolean(TELEGRAM_BOT_TOKEN && TELEGRAM_CHAT_IDS.split(",").some(validTelegramChatId));

async function recordSecurityEvent(event) {
  const result = await mutateStore(store => {
    const record = appendAuditLog(store, event);
    const cutoff = Date.now() - 15 * 60 * 1000;
    const repeatedInvalid = event?.alertOnRepeated === true &&
      store.auditLogs.filter(item =>
        ["invalid_key_attempt", "happ_site_key_invalid_attempt"].includes(item.eventType) &&
        Date.parse(item.at || "") >= cutoff
      ).length >= 5;
    return { record, shouldNotify: event?.notify === true || repeatedInvalid };
  });
  if (result.shouldNotify) sendTelegramSecurityAlert(result.record).catch(() => {});
  return result.record;
}

async function sendTelegramSecurityAlert(record) {
  if (!telegramConfigured()) return false;
  const cooldownKey = String(record.eventType || "event") + ":" +
    (record.eventType === "invalid_key_attempt" ? "aggregate" : String(record.metadata?.keySuffix || record.targetId || "none"));
  const now = Date.now();
  if (now - (telegramCooldowns.get(cooldownKey) || 0) < 5 * 60 * 1000) return false;
  telegramCooldowns.set(cooldownKey, now);
  if (telegramCooldowns.size > 1000) {
    for (const [entry, time] of telegramCooldowns) if (now - time > 60 * 60 * 1000) telegramCooldowns.delete(entry);
  }

  const store = record.targetType === "key" && record.targetId
    ? await readStore().catch(() => emptyStore())
    : null;
  const key = store ? store.keys.find(item => item.id === record.targetId) || null : null;
  const activation = key && store ? store.activations.find(item => item.keyId === key.id) || null : null;
  const reseller = key?.resellerId && store
    ? store.resellers.find(item => item.id === key.resellerId) || null
    : null;
  const ip = String(activation?.lastIp || "");
  const device = String(activation?.deviceModel || "غير متاح");
  const platform = String(activation?.devicePlatform || "غير معروف");
  const labels = {
    happ_hwid_bound: "تم ربط جهاز Happ لأول مرة",
    happ_hwid_mismatch: "محاولة مشاركة اشتراك من جهاز آخر",
    happ_site_key_device_mismatch: "محاولة استخدام كود موقع HAPP على جهاز ثانٍ",
    happ_site_key_invalid_attempt: "محاولات إدخال أكواد HAPP غير صالحة",
    happ_site_key_activated: "تم تفعيل كود موقع HAPP لأول مرة",
    key_locked_another_device: "محاولة إدخال المفتاح من جهاز آخر",
    key_disabled: "تم إيقاف مفتاح",
    repeated_invalid_access: "تكررت محاولات وصول غير صالحة"
  };
  const suffix = record.metadata?.keySuffix ? "****" + record.metadata.keySuffix : "غير معروف";
  const message = [
    "🚨 HAX_NON_ROOT",
    "الحدث: " + (labels[record.eventType] || record.eventType),
    "المفتاح الكامل: " + String(key?.code || suffix),
    "مالك المفتاح: " + String(key ? (reseller?.label || "الإدارة") : "غير متاح"),
    "IP المرتبط بالتفعيل: " + (net.isIP(ip) ? ip : "غير مسجل لهذا التفعيل"),
    "الجهاز المسجل: " + device,
    "النظام: " + platform,
    "الوقت: " + new Date(record.at).toISOString() + " UTC"
  ].join(String.fromCharCode(10));

  const inlineKeyboard = [];
  if (net.isIP(ip)) {
    inlineKeyboard.push([{
      text: "🚫 حظر IP نهائياً",
      callback_data: "admin:site:banip:" + ip
    }]);
  }
  if (key?.id) {
    inlineKeyboard.push([{
      text: "⛔ إظهار رسالة انتهاء المفتاح",
      callback_data: "admin:key:disable:" + key.id
    }]);
  }
  const chats = TELEGRAM_CHAT_IDS.split(",").map(value => value.trim()).filter(validTelegramChatId);
  const results = await Promise.allSettled(chats.map(chat_id => fetch(
    "https://api.telegram.org/bot" + TELEGRAM_BOT_TOKEN + "/sendMessage",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id, text: message, disable_web_page_preview: true,
        ...(inlineKeyboard.length ? { reply_markup: { inline_keyboard: inlineKeyboard } } : {})
      }),
      signal: AbortSignal.timeout(5000)
    }
  )));
  return results.some(result => result.status === "fulfilled" && result.value.ok);
}

async function listSecurityBackups() {
  await fs.mkdir(BACKUP_DIR, { recursive: true });
  const names = await fs.readdir(BACKUP_DIR);
  const files = [];
  for (const name of names) {
    if (!isSafeBackupId(name)) continue;
    try {
      const stat = await fs.stat(path.join(BACKUP_DIR, name));
      if (stat.isFile()) files.push({
        id: name,
        kind: name.startsWith("hax-daily-") ? "daily" : (name.startsWith("hax-pre-restore-") ? "pre-restore" : "manual"),
        createdAt: stat.mtime.toISOString(),
        sizeBytes: stat.size
      });
    } catch {}
  }
  return files.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
}

async function pruneSecurityBackups() {
  const files = await listSecurityBackups();
  for (const item of files.slice(BACKUP_RETENTION)) {
    await fs.unlink(path.join(BACKUP_DIR, item.id)).catch(() => {});
  }
}

async function createEncryptedSecurityBackup(kind = "manual") {
  const key = backupEncryptionKey();
  if (!key) {
    const error = new Error("BACKUP_ENCRYPTION_KEY_MISSING");
    error.code = "BACKUP_ENCRYPTION_KEY_MISSING";
    throw error;
  }
  await fs.mkdir(BACKUP_DIR, { recursive: true });
  const store = await readStore();
  const payload = encryptBackup(Buffer.from(JSON.stringify(store)), key);
  const stamp = new Date().toISOString().replace(/[^0-9TZ-]/g, "-");
  const id = "hax-" + kind + "-backup-" + stamp + "-" + crypto.randomBytes(4).toString("hex") + ".json.gz.enc";
  await fs.writeFile(path.join(BACKUP_DIR, id), payload, { mode: 0o600, flag: "wx" });
  await pruneSecurityBackups();
  const stat = await fs.stat(path.join(BACKUP_DIR, id));
  return { id, kind, createdAt: stat.mtime.toISOString(), sizeBytes: stat.size };
}

async function runSecurityMaintenance() {
  try {
    const now = Date.now();
    await mutateStore(store => {
      for (const key of store.keys) {
        const expiry = Date.parse(key.expiresAt || "");
        if (Number.isFinite(expiry) && expiry <= now && !key.expiryAuditAt) {
          key.expiryAuditAt = new Date(expiry).toISOString();
          appendAuditLog(store, {
            actorRole: "system", eventType: "key_expired", targetType: "key", targetId: key.id,
            metadata: { keySuffix: String(key.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4) }
          });
        }
      }
    });
    if (!backupEncryptionKey()) return;
    const backups = await listSecurityBackups();
    const latest = backups[0];
    if (!latest || now - Date.parse(latest.createdAt) >= 24 * 60 * 60 * 1000) {
      await createEncryptedSecurityBackup("daily");
    }
  } catch (error) {
    console.warn("[SECURITY_MAINTENANCE] " + (error.code || "MAINTENANCE_FAILED"));
  }
}

const securityLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: "draft-7",
  legacyHeaders: false, message: { error: "محاولات كثيرة على أدوات الحماية. حاول لاحقاً." }
});


function siteProxySecretMatches(value) {
  const actual = Buffer.from(String(value || ""), "utf8");
  const expected = Buffer.from(HAX_SITE_PROXY_SECRET, "utf8");
  return expected.length >= 48 && actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}


const SITE_BANNED_ACCESS_MESSAGE = "You are banned fake you🖕";

function isActivationSiteBanned(store, activation) {
  if (!activation) return false;
  return isSiteBanMatch(store, activation.lastIp, activation.visitorHash);
}

function isRequestSiteBanned(store, req) {
  const ip = req.haxSiteIp || req.haxClientIp || requestClientIp(req);
  return isSiteBanMatch(store, ip, req.haxVisitorHash);
}

function hasPublicSiteProxyHeaders(req) {
  const ip = String(req.get("x-hax-client-ip") || "").trim();
  const visitorId = String(req.get("x-hax-visitor-id") || "").trim();
  return net.isIP(ip) && /^[A-Za-z0-9_-]{16,128}$/.test(visitorId);
}

function requestClientIp(req) {
  const forwardedIp = String(req.get("x-hax-client-ip") || "").trim();
  if ((siteProxySecretMatches(req.get("x-hax-proxy-secret")) || hasPublicSiteProxyHeaders(req)) &&
      net.isIP(forwardedIp)) return forwardedIp;
  const ip = String(req.ip || req.socket?.remoteAddress || "").trim();
  return net.isIP(ip) ? ip : "";
}

const VPN_CHECK_CACHE_MS = 15 * 60 * 1000;
const VPN_CHECK_TIMEOUT_MS = 6500;
const VPN_DETECT_API = "https://iplogs.com/v1/check";

async function inspectVpnIp(ip, userAgent = "") {
  if (!net.isIP(String(ip || ""))) {
    return { checked: false, isVpn: false, verdict: "unavailable", score: 0, provider: "" };
  }

  try {
    const store = await readStore();
    const now = Date.now();
    const cached = store.siteVisitors.find(item =>
      item.ip === ip &&
      typeof item.vpnDetected === "boolean" &&
      Number.isFinite(Date.parse(item.vpnCheckedAt || "")) &&
      now - Date.parse(item.vpnCheckedAt) < VPN_CHECK_CACHE_MS
    );
    if (cached) {
      return {
        checked: true,
        isVpn: cached.vpnDetected === true,
        verdict: String(cached.vpnVerdict || (cached.vpnDetected ? "vpn_detected" : "clean")),
        score: Number(cached.vpnScore || 0),
        provider: String(cached.vpnProvider || ""),
        cached: true
      };
    }

    const response = await fetch(VPN_DETECT_API, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({ ip, user_agent: String(userAgent || "").slice(0, 240) }),
      signal: AbortSignal.timeout(VPN_CHECK_TIMEOUT_MS)
    });
    if (!response.ok) {
      console.warn("[VPN_CHECK] Provider returned HTTP " + response.status);
      return { checked: false, isVpn: false, verdict: "unavailable", score: 0, provider: "" };
    }
    const data = await response.json();
    const verdict = String(data.verdict || "unknown").toLowerCase();
    const score = Number(data.score || 0);
    const confidence = Number(data.confidence || 0);
    const ipInfo = data.ip_info && typeof data.ip_info === "object" ? data.ip_info : {};
    const matchedSignals = Array.isArray(data.signals)
      ? data.signals.filter(item => item && item.matched === true).map(item => String(item.type || ""))
      : [];
    const isVpn = isVpnOrProxyResult(data);
    return {
      checked: true,
      isVpn,
      verdict,
      score: Number.isFinite(score) ? score : 0,
      provider: String(ipInfo.vpn_provider || ipInfo.org || "").slice(0, 100),
      signals: matchedSignals.slice(0, 12),
      requestId: String(data.request_id || "").slice(0, 80),
      cached: false
    };
  } catch (error) {
    // Fail open if the external reputation provider is unavailable; do not lock
    // ordinary visitors out because a third-party API is having an outage.
    console.warn("[VPN_CHECK] Unavailable: " + String(error.message || error).slice(0, 180));
    return { checked: false, isVpn: false, verdict: "unavailable", score: 0, provider: "" };
  }
}

async function saveVpnCheckForRequest(req, result) {
  if (!result?.checked || !req.haxVisitorHash || !req.haxSiteIp) return;
  const now = new Date().toISOString();
  const userAgent = String(req.get("x-hax-client-ua") || req.get("user-agent") || "").slice(0, 240);
  const page = String(req.get("x-hax-site-path") || req.originalUrl || req.path || "/")
    .replace(/[<>\\u0000-\\u001f]/g, "").slice(0, 180);
  const referrer = String(req.get("referer") || "").slice(0, 240);
  await mutateStore(store => {
    let visitor = store.siteVisitors.find(item => item.visitorHash === req.haxVisitorHash);
    if (!visitor) {
      visitor = {
        id: newId(), visitorHash: req.haxVisitorHash, ip: req.haxSiteIp,
        firstSeenAt: now, lastSeenAt: now, visitCount: 1,
        userAgent, page, referrer
      };
      store.siteVisitors.unshift(visitor);
    } else {
      visitor.ip = req.haxSiteIp;
      visitor.lastSeenAt = now;
      visitor.userAgent = userAgent || visitor.userAgent;
      visitor.page = page || visitor.page;
      visitor.referrer = referrer || visitor.referrer;
    }
    visitor.vpnDetected = result.isVpn === true;
    visitor.vpnVerdict = String(result.verdict || "unknown").slice(0, 40);
    visitor.vpnScore = Number(result.score || 0);
    visitor.vpnProvider = String(result.provider || "").slice(0, 100);
    visitor.vpnCheckedAt = now;
    store.siteVisitors = store.siteVisitors.slice(0, 10000);

    if (result.isVpn) {
      const recentEvent = store.securityAttacks.find(item =>
        item.category === "vpn_detected" && item.ip === req.haxSiteIp &&
        Date.now() - Date.parse(item.at || "") < VPN_CHECK_CACHE_MS
      );
      if (!recentEvent) {
        store.securityAttacks.unshift({
          id: newId(), at: now, ip: req.haxSiteIp, source: "Nacer_Website",
          category: "vpn_detected", severity: "high",
          indicators: (result.signals || ["vpn_ip_intelligence"]).slice(0, 8),
          method: String(req.method || "GET").slice(0, 12),
          route: page,
          statusCode: 403,
          userAgent,
          deviceModel: inferDeviceFromUserAgent(userAgent),
          platform: String(req.get("x-hax-client-platform") || req.get("sec-ch-ua-platform") || "").replace(/[\\"<>]/g, "").slice(0, 60),
          origin: String(req.get("origin") || "").slice(0, 180),
          referrer,
          clientType: "browser_or_unknown",
          keySuffix: "",
          keyFingerprint: "",
          attemptedUsername: "",
          vpnVerdict: String(result.verdict || "vpn_detected"),
          vpnScore: Number(result.score || 0),
          vpnProvider: String(result.provider || "").slice(0, 100)
        });
        store.securityAttacks = store.securityAttacks.slice(0, 20000);
      }
    }
  });
}

const VPN_BLOCK_MESSAGE = "اكتشف نظام الحماية اتصالاً عبر VPN أو Proxy أو Tor. أوقفه ثم أعد تحميل الصفحة للمتابعة. إذا كان عنوان IP الأصلي محظوراً مسبقاً فسيظل الحظر سارياً بعد إيقاف VPN.";

function classifySecurityRequest(req) {
  const pathValue = String(req.get("x-hax-site-path") || req.originalUrl || req.path || "").slice(0, 1600);
  const ua = String(req.get("x-hax-client-ua") || req.get("user-agent") || "").slice(0, 240);
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const searchable = (pathValue + " " + JSON.stringify(body).slice(0, 5000)).toLowerCase();
  const indicators = [];
  let category = "";
  let severity = "info";
  const signatures = [
    ["command_injection", /(?:;|&&|\|\|)\s*(?:bash|sh|cmd|powershell|curl|wget|nc|netcat|python|perl|php)\b|(?:bash|sh)\s+-c|powershell\s+-enc|mkfifo|\/etc\/passwd|\/bin\/(?:bash|sh)/i],
    ["sql_injection", /union\s+(?:all\s+)?select|information_schema|sleep\s*\(|benchmark\s*\(|or\s+1\s*=\s*1|drop\s+table|insert\s+into/i],
    ["xss", /<\s*script|javascript\s*:|onerror\s*=|onload\s*=|<\s*svg|document\.cookie|alert\s*\(/i],
    ["path_traversal", /(?:\.\.\/|\.\.\\|%2e%2e(?:%2f|%5c)|%252e%252e)|\/etc\/passwd|\\windows\\win\.ini/i]
  ];
  for (const [name, pattern] of signatures) {
    if (pattern.test(searchable)) {
      category = name; severity = "critical"; indicators.push(name);
    }
  }
  const scannerPattern = /(?:^|\/)\.(?:env|git|svn)|wp-login|wp-admin|xmlrpc\.php|phpmyadmin|adminer|actuator|server-status|vendor\/phpunit|cgi-bin|\.aws|\.ssh/i;
  if (!category && scannerPattern.test(pathValue)) {
    category = "automated_scanner_probe"; severity = "high"; indicators.push("known_sensitive_path_probe");
  }
  const scriptPattern = /(?:curl|wget|python-requests|go-http-client|node-fetch|libwww-perl|sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|ffuf|feroxbuster|nuclei|wpscan|acunetix|nessus|metasploit|termux)/i;
  const clientType = scriptPattern.test(ua) ? "cli_or_automation" : "browser_or_unknown";
  if (!category && clientType === "cli_or_automation" &&
      (/^\/api\/auth\//.test(pathValue) || scannerPattern.test(pathValue))) {
    category = "script_or_cli_access"; severity = "info"; indicators.push("cli_automation_user_agent");
  }
  if (!category) return null;
  const code = String(body.code || body.key || "").replace(/\s/g, "");
  const username = String(body.username || "").replace(/[<>\u0000-\u001f]/g, "").slice(0, 80);
  return {
    category, severity, indicators, clientType,
    keySuffix: code ? code.replace(/[^A-Za-z0-9]/g, "").slice(-4).toUpperCase() : "",
    keyFingerprint: code ? sha256(code).slice(0, 20) : "",
    username
  };
}

async function sendAttackTelegramAlert(record) {
  if (!telegramConfigured()) return false;
  const cooldownKey = "attack:" + sha256(record.ip || "unknown").slice(0, 16) + ":" +
    String(record.category || "event") + ":" +
    String(record.keyFingerprint || record.visitorHash || record.id || "none").slice(0, 32);
  const now = Date.now();
  if (now - (telegramCooldowns.get(cooldownKey) || 0) < 5 * 60 * 1000) return false;
  telegramCooldowns.set(cooldownKey, now);
  const message = [
    "🚨 HAX_NON_ROOT · إنذار أمني",
    "التصنيف: " + String(record.category === "site_visit" ? "زيارة موقع جديدة" :
      (record.category === "key_activated" ? "تفعيل مفتاح جديد" : (record.category || "غير معروف"))),
    "الخطورة: " + String(record.severity || "غير معروف"),
    "IP: " + String(record.ip || "غير معروف"),
    "الصفحة/الطلب: " + String(record.method || "GET") + " " + String(record.route || "/").slice(0, 140),
    "اسم الجهاز: " + String(record.deviceModel || "غير متاح"),
    "المتصفح: " + String(record.userAgent || "غير معروف").slice(0, 160),
    "النظام: " + String(record.platform || "غير معروف") + (record.deviceModel ? " · " + String(record.deviceModel) : ""),
    "الاسم المدخل: " + String(record.attemptedUsername || "—"),
    "المفتاح الكامل: " + String(record.attemptedKey || "لم يُدخل مفتاحاً أثناء هذه الزيارة"),
    "مالك المفتاح: " + String(record.keyOwner || "غير مرتبط بمفتاح معروف"),
    "الجهاز المسجل على المفتاح: " + String(record.registeredDeviceModel || "غير متاح — لم يُعثر على تفعيل مسجل"),
    "جهاز المحاولة: " + String(record.deviceModel || "غير معروف") +
      (record.platform ? " · " + String(record.platform) : ""),
    "المصدر: " + String(record.origin || "غير متاح"),
    "الحالة: HTTP " + String(record.statusCode || 0),
    "الوقت: " + String(record.at || new Date().toISOString()),
    record.autoBanned
      ? "⛔ تم تقييد معرّف المتصفح تلقائياً بشكل مؤقت حتى " + String(record.banExpiresAt || "وقت غير محدد") + "."
      : "تم تسجيل المحاولة للمراجعة."
  ].join(String.fromCharCode(10));
  const chats = TELEGRAM_CHAT_IDS.split(",").map(value => value.trim()).filter(validTelegramChatId);
  const results = await Promise.allSettled(chats.map(chat_id => fetch(
    "https://api.telegram.org/bot" + TELEGRAM_BOT_TOKEN + "/sendMessage",
    { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id, text: message, disable_web_page_preview: true,
        ...(net.isIP(String(record.ip || "")) ? {
          reply_markup: { inline_keyboard: [
            [{
              text: "🚫 حظر IP نهائياً",
              callback_data: "admin:site:banattack:" + String(record.id || "")
            }],
            ...(record.matchedKeyId ? [[{
              text: "🔑 تعطيل هذا المفتاح نهائياً",
              callback_data: "admin:site:banattackkey:" + String(record.id || "")
            }]] : [])
          ] }
        } : {})
      }),
      signal: AbortSignal.timeout(5000) }
  )));
  return results.some(result => result.status === "fulfilled" && result.value.ok);
}

async function recordSecurityAttack(req, detection, statusCode, source = "HAX_RESELLER", options = {}) {
  const ip = String(req.haxClientIp || requestClientIp(req) || "");
  if (!ip) return null;
  const visitorHash = req.haxVisitorHash || null;
  const record = await mutateStore(store => {
    const now = Date.now();
    const at = new Date(now).toISOString();
    const attemptedKey = String(detection.attemptedKey || "").replace(/[<>\\u0000-\\u001f]/g, "").slice(0, 120);
    const normalizedAttempt = normalizeLicenseCode(attemptedKey);
    const matchedKey = normalizedAttempt
      ? store.keys.find(item => normalizeLicenseCode(item.code) === normalizedAttempt)
      : null;
    const activation = matchedKey ? store.activations.find(item => item.keyId === matchedKey.id) : null;
    const reseller = matchedKey?.resellerId
      ? store.resellers.find(item => item.id === matchedKey.resellerId)
      : null;
    const event = {
      id: newId(), at, ip, source, category: detection.category,
      severity: detection.severity, indicators: detection.indicators.slice(0, 8),
      method: String(req.method || "GET").slice(0, 12),
      route: String(req.get("x-hax-site-path") || req.originalUrl || req.path || "/").slice(0, 180),
      statusCode: Number(statusCode || 0),
      userAgent: String(req.get("x-hax-client-ua") || req.get("user-agent") || "").slice(0, 240),
      platform: String(req.get("sec-ch-ua-platform") || "").replace(/["<>]/g, "").slice(0, 60),
      deviceModel: String(detection.deviceModel || req.get("x-hax-client-model") || req.get("sec-ch-ua-model") || inferDeviceFromUserAgent(req.get("x-hax-client-ua") || req.get("user-agent"))).replace(/["<>]/g, "").slice(0, 80),
      platform: String(req.get("x-hax-client-platform") || req.get("sec-ch-ua-platform") || ((req.get("x-hax-client-ua") || req.get("user-agent") || "").match(/Android|Windows|iPhone|iPad|Mac OS|Linux/i) || ["غير معروف"])[0]).replace(/["<>]/g, "").slice(0, 60),
      origin: String(req.get("origin") || "").slice(0, 180),
      referrer: String(req.get("referer") || "").slice(0, 240),
      clientType: detection.clientType, keySuffix: detection.keySuffix || "",
      keyFingerprint: detection.keyFingerprint || "",
      // Store the complete value only when it is a real issued key.
      // Unrecognized submissions are represented by their non-secret suffix.
      attemptedKey: matchedKey
        ? String(matchedKey.code)
        : (attemptedKey ? "مفتاح غير مسجل ••••" + String(detection.keySuffix || "").slice(-4) : ""),
      matchedKeyId: matchedKey?.id || "",
      keyOwner: matchedKey ? (reseller?.label || "الإدارة") : "",
      registeredDeviceModel: String(activation?.deviceModel || "").slice(0, 100),
      registeredDevicePlatform: String(activation?.devicePlatform || "").slice(0, 50),
      attemptedUsername: detection.username || "",
      visitorHash: visitorHash || undefined
    };
    store.securityAttacks.unshift(event);
    store.securityAttacks = store.securityAttacks.slice(0, 20000);
    const recent = visitorHash ? store.securityAttacks.filter(item =>
      item.visitorHash === visitorHash && Date.parse(item.at || "") >= now - 10 * 60 * 1000
    ) : [];
    const shouldBan = shouldAutoBanVisitor(recent, visitorHash);
    let ban = null;
    if (shouldBan) {
      const expiresAt = new Date(now + AUTO_SITE_BAN_DURATION_MS).toISOString();
      ban = store.siteBans.find(item =>
        item.type === "automatic_attack" &&
        isActiveSiteBan(item) &&
        item.visitorHash === visitorHash
      );
      if (!ban) {
        ban = {
          id: newId(), type: "automatic_attack", ip, visitorHash,
          reason: "تقييد تلقائي مؤقت: " + detection.category, source, active: true,
          createdAt: at, expiresAt
        };
        store.siteBans.unshift(ban);
        store.siteBans = store.siteBans.slice(0, 5000);
      } else {
        ban.ip = ip;
        ban.expiresAt = expiresAt;
        ban.reason = "تقييد تلقائي مؤقت: " + detection.category;
      }
      event.autoBanned = true;
      event.banExpiresAt = expiresAt;
    }
    return { event, shouldAlert: options.forceAlert === true || detection.severity === "critical" || Boolean(ban) };
  });
  if (record.shouldAlert) sendAttackTelegramAlert(record.event).catch(() => {});
  return record.event;
}

async function isClientBlocked(ip, visitorHash = null) {
  if (!ip) return false;
  const store = await readStore();
  return isSiteBanMatch(store, ip, visitorHash);
}

app.use(async (req, res, next) => {
  try {
    // Authenticated HAPP gateway requests are server-to-server traffic, not
    // public website visitors. Do not let a public IP/visitor ban return 403
    // for this route. The route itself still validates the internal secret,
    // token, device HWID hash, activation and expiry before serving anything.
    if (
      (req.path.startsWith("/api/private/subscription/") ||
       req.path.startsWith("/api/private/subscription-config/")) &&
      suppliedSubscriptionSecretMatches(req.get("x-hax-subscription-secret"))
    ) {
      req.haxClientIp = "";
      req.haxVisitorHash = null;
      return next();
    }

    req.haxClientIp = requestClientIp(req);
    const visitorId = (
      siteProxySecretMatches(req.get("x-hax-proxy-secret")) ||
      hasPublicSiteProxyHeaders(req) ||
      isTrustedDirectWebsiteRequest(req)
    ) ? String(req.get("x-hax-visitor-id") || "").trim() : "";
    req.haxVisitorHash = /^[A-Za-z0-9_-]{16,128}$/.test(visitorId) ? sha256(visitorId) : null;
    // A banned public IP must not lock the owner out of the admin system.
    // Allow the rate-limited admin login endpoint so valid credentials can be
    // checked, then allow /api/admin/* only when its Bearer token is a current
    // signed admin session. Reseller/public requests remain subject to IP bans.
    const isAdminLoginRequest = req.method === "POST" && req.path === "/api/auth/admin/login";
    let hasCurrentAdminSession = false;
    if (req.path.startsWith("/api/admin/")) {
      const header = String(req.headers.authorization || "");
      const token = header.startsWith("Bearer ") ? header.slice(7) : "";
      if (token) {
        try {
          const payload = jwt.verify(token, JWT_SECRET, { issuer: "hax-reseller", algorithms: ["HS256"] });
          if (payload && payload.role === "admin") {
            const authStore = await readStore();
            hasCurrentAdminSession =
              Number(payload.sessionVersion || 0) === Number(authStore.settings.adminSessionVersion || 0);
          }
        } catch {
          hasCurrentAdminSession = false;
        }
      }
    }

    const isClientKeyValidation = req.path === "/api/check" || req.path === "/api/verify";
    if (req.haxClientIp && await isClientBlocked(req.haxClientIp, req.haxVisitorHash) &&
        !isAdminLoginRequest && !hasCurrentAdminSession && !isClientKeyValidation) {
      res.setHeader("Cache-Control", "no-store");
      if (req.path.startsWith("/api/")) {
        return res.status(403).json({
          blocked: true, reason: "security_block",
          message: SITE_BANNED_ACCESS_MESSAGE,
          error: SITE_BANNED_ACCESS_MESSAGE
        });
      }
      return res.status(403).type("html").send("<!doctype html><html lang='ar' dir='rtl'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>HAX · Access blocked</title><body style='margin:0;background:#07080b;color:#fff;font:16px Arial;min-height:100vh;display:grid;place-items:center'><main style='max-width:560px;margin:24px;padding:32px;border:1px solid #7d1829;border-radius:18px;background:#111318;text-align:center'><h1 style='color:#ff475f'>تم حظر الوصول</h1><p>تم إيقاف هذا الاتصال بسبب نشاط أمني غير مسموح.</p><small style='color:#aaa'>HAX_NON_ROOT Security</small></main></body></html>");
    }
    const detection = classifySecurityRequest(req);
    if (detection) res.once("finish", () => {
      recordSecurityAttack(req, detection, res.statusCode,
        (siteProxySecretMatches(req.get("x-hax-proxy-secret")) || hasPublicSiteProxyHeaders(req)) ? "Nacer_Website" : "HAX_RESELLER"
      ).catch(error => console.warn("[SECURITY_ATTACK_LOG]", error.message));
    });
    next();
  } catch (error) { next(error); }
});

function publicSiteProxyGate(req, res, next) {
  // In direct Pages-to-Railway fallback mode, derive the client IP from Express'
  // trusted Railway proxy chain instead of accepting a browser-supplied IP.
  const directWebsite = isTrustedDirectWebsiteRequest(req);
  const ip = String(req.get("x-hax-client-ip") || (directWebsite ? requestClientIp(req) : "")).trim();
  if (!net.isIP(ip)) return res.status(400).json({ error: "عنوان IP غير صالح." });
  const visitorId = String(req.get("x-hax-visitor-id") || "").trim();
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(visitorId)) {
    return res.status(400).json({ error: "معرّف الزيارة غير صالح." });
  }
  req.haxSiteIp = ip;
  req.haxClientIp = ip;
  req.haxVisitorHash = sha256(visitorId);
  next();
}

function siteProxyGate(req, res, next) {
  if (!siteProxySecretMatches(req.get("x-hax-proxy-secret"))) {
    return res.status(404).json({ error: "Not found" });
  }
  const ip = String(req.get("x-hax-client-ip") || "").trim();
  if (!net.isIP(ip)) return res.status(400).json({ error: "عنوان IP غير صالح." });
  const visitorId = String(req.get("x-hax-visitor-id") || "").trim();
  req.haxSiteIp = ip;
  req.haxVisitorHash = /^[A-Za-z0-9_-]{16,128}$/.test(visitorId) ? sha256(visitorId) : null;
  next();
}

function siteAccessGate(req, res, next) {
  // Preserve the authenticated HAX_PASSWORD service bridge when it is configured.
  // Cloudflare's public website uses the no-secret visitor-header path instead.
  if (siteProxySecretMatches(req.get("x-hax-proxy-secret"))) {
    return siteProxyGate(req, res, next);
  }
  return publicSiteProxyGate(req, res, next);
}

async function siteIpGate(req, res, next) {
  // Accept the legacy shared-secret proxy, the existing Pages Worker visitor
  // headers, or the narrowly allowlisted direct Pages-to-Railway fallback.
  const hasLegacySecret = Boolean(req.get("x-hax-proxy-secret"));
  const hasDirectWebsite = isTrustedDirectWebsiteRequest(req);
  if (!hasLegacySecret && !hasPublicSiteProxyHeaders(req) && !hasDirectWebsite) return next();
  const gate = hasLegacySecret ? siteProxyGate : publicSiteProxyGate;

  return gate(req, res, async () => {
    try {
      const store = await readStore();
      const banned = isSiteBanMatch(store, req.haxSiteIp, req.haxVisitorHash);
      if (banned) {
        return res.status(403).json({
          blocked: true, reason: "site_ip_banned",
          error: "تم حظر هذا الاتصال من موقع HAX_NON_ROOT."
        });
      }
      const vpn = await inspectVpnIp(req.haxSiteIp, req.get("x-hax-client-ua") || req.get("user-agent"));
      if (vpn.checked) await saveVpnCheckForRequest(req, vpn);
      if (vpn.isVpn) {
        return res.status(403).json({
          blocked: true, reason: "vpn_required", error: VPN_BLOCK_MESSAGE,
          vpn: true, verdict: vpn.verdict, score: vpn.score
        });
      }
      next();
    } catch (error) {
      next(error);
    }
  });
}

function securityRequestAudit(req, res, next) {
  let responseBody = null;
  const originalJson = res.json.bind(res);
  res.json = body => {
    responseBody = body;
    return originalJson(body);
  };
  res.once("finish", () => {
    if (req.auth && ["POST", "PATCH", "PUT", "DELETE"].includes(req.method) &&
        (req.path.startsWith("/api/admin/") || req.path.startsWith("/api/reseller/"))) {
      const p = req.path;
      let eventType = req.auth.role + "_action";
      if (p.endsWith("/keys") && req.method === "POST") eventType = "key_created";
      else if (p.includes("/keys/") && (p.endsWith("/reset") || p.endsWith("/unlink"))) eventType = "key_device_unlinked";
      else if (p.includes("/keys/") && req.method === "DELETE") eventType = "key_deleted";
      else if (p.includes("/keys/") && req.method === "PATCH") {
        eventType = req.body?.isActive === false ? "key_disabled" : (req.body?.isActive === true ? "key_enabled" : "key_updated");
      } else if (p.endsWith("/resellers") && req.method === "POST") eventType = "reseller_created";
      else if (p.includes("/resellers/") && req.method === "DELETE") eventType = "reseller_deleted";
      else if (p.endsWith("/balance")) eventType = "reseller_balance_changed";
      else if (p.includes("/maintenance")) eventType = "maintenance_changed";
      recordSecurityEvent({
        actorRole: req.auth.role, actorId: req.auth.sub, eventType,
        targetType: p.includes("/keys") ? "key" : (p.includes("/resellers") ? "reseller" : "settings"),
        targetId: req.params?.id || null,
        notify: eventType === "key_disabled",
        metadata: {
          method: req.method, route: p, httpStatus: res.statusCode,
          ...(req.body?.amount !== undefined ? { amount: req.body.amount } : {})
        }
      }).catch(() => {});
    }

    if (req.path === "/api/verify" && responseBody && responseBody.valid === false) {
      const reason = String(responseBody.reason || "");
      if (["key_locked_another_device", "subscription_distribution_banned", "code_not_found", "code_disabled", "invalid_format", "missing_params"].includes(reason)) {
        const suffix = String(req.body?.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4);
        const eventType = reason === "key_locked_another_device" ? "key_locked_another_device" :
          (reason === "subscription_distribution_banned" ? "subscription_distribution_banned" : "invalid_key_attempt");
        recordSecurityEvent({
          actorRole: "client", eventType, targetType: "key",
          metadata: { keySuffix: suffix, reason },
          notify: reason === "key_locked_another_device" || reason === "subscription_distribution_banned",
          alertOnRepeated: reason !== "key_locked_another_device" && reason !== "subscription_distribution_banned"
        }).catch(() => {});
        const rawCode = String(req.body?.code || "").replace(/\\s/g, "");
        recordSecurityAttack(req, {
          category: "invalid_key_attempt", severity: "low",
          indicators: [reason], clientType: "browser_or_unknown",
          keySuffix: suffix.toUpperCase(),
          keyFingerprint: rawCode ? sha256(normalizeLicenseCode(rawCode)).slice(0, 20) : "",
          attemptedKey: rawCode,
          deviceModel: String(req.body?.device_model || req.get("sec-ch-ua-model") || inferDeviceFromUserAgent(req.get("user-agent"))).slice(0, 100),
          username: ""
        }, res.statusCode, "Nacer_Website").catch(() => {});
      }
    }
  });
  next();
}

function licenseStatus(key, maintenanceStartedAt = null) {
  const now = Date.now();
  const originalExpiry = key.expiresAt ? Date.parse(key.expiresAt) : NaN;
  const started = Number.isFinite(originalExpiry);
  const pauseAt = Date.parse(key.clientMaintenancePausedAt || maintenanceStartedAt || "");
  const paused = started && Number.isFinite(pauseAt) && originalExpiry > pauseAt;
  const effectiveExpiry = started ? originalExpiry + (paused ? Math.max(0, now - pauseAt) : 0) : NaN;
  const expired = started && effectiveExpiry <= now;
  const stopped = key.isActive === false;
  return {
    started,
    expired,
    paused,
    expiresAt: started ? new Date(effectiveExpiry).toISOString() : key.expiresAt,
    status: stopped ? "STOPPED" : (expired ? "EXPIRED" : (started ? "ACTIVE" : "NOT_STARTED"))
  };
}

function publicReseller(store, reseller) {
  return {
    id: reseller.id,
    label: reseller.label,
    displayCode: reseller.displayCode,
    balance: reseller.balance,
    createdAt: reseller.createdAt,
    keysCount: store.keys.filter(key => key.resellerId === reseller.id).length
  };
}

app.get("/claim", (_req, res, next) => {
  res.setHeader("Content-Security-Policy",
    "default-src 'self'; script-src 'self' https://challenges.cloudflare.com https://fonts.googleapis.com; " +
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; " +
    "img-src 'self' data: https:; connect-src 'self' https://challenges.cloudflare.com; " +
    "frame-src https://challenges.cloudflare.com; object-src 'none'; base-uri 'self'; " +
    "form-action 'self'; frame-ancestors 'none'");
  next();
});
app.get("/health", (_req, res) => res.json({
  ok: true,
  service: "HAX_RESELLER",
  siteProxyAuth: "no-secret-public-tracking",
  publicSiteTracking: true,
  publicSiteAccessCheck: true,
  privateSecurityControls: "protected"
}));

app.post("/api/auth/admin/login", authLimiter, async (req, res) => {
  const username = String(req.body?.username || ADMIN_USERNAME);
  const password = String(req.body?.password || "");
  const store = await readStore();
  const expectedHash = store.settings.adminPasswordHash || await ADMIN_PASSWORD_HASH;
  const isDashboardAdmin = username === ADMIN_USERNAME;
  const isTelegramBotAdmin = Boolean(HAX_BOT_ADMIN_USERNAME && username === HAX_BOT_ADMIN_USERNAME);
  const validPass = isDashboardAdmin
    ? await bcrypt.compare(password, expectedHash)
    : (isTelegramBotAdmin && await bcrypt.compare(password, await HAX_BOT_ADMIN_PASSWORD_HASH));
  if (!validPass) {
    const suffix = String(username || "").replace(/[^A-Za-z0-9]/g, "").slice(-4);
    await recordSecurityEvent({ actorRole: "anonymous", eventType: "admin_login_failed", targetType: "system", metadata: { reason: "invalid_credentials", ip: req.haxClientIp || requestClientIp(req), attemptedUsername: username.slice(0, 80), usernameSuffix: suffix } });
    recordSecurityAttack(req, {
      category: "admin_login_failed", severity: "low", indicators: ["invalid_admin_credentials"],
      clientType: /(?:curl|wget|python-requests|go-http-client|termux)/i.test(String(req.get("user-agent") || "")) ? "cli_or_automation" : "browser_or_unknown",
      keySuffix: "", keyFingerprint: "", username: username.slice(0, 80)
    }, 401, "HAX_RESELLER").catch(() => {});
    return res.status(401).json({ error: "بيانات الدخول غير صحيحة." });
  }
  await recordSecurityEvent({ actorRole: "admin", actorId: "admin", eventType: "admin_login_success", targetType: "system" });
  return res.json({ token: issueToken("admin", "admin", store.settings.adminSessionVersion || 0), role: "admin", expiresIn: 28800 });
});

app.post("/api/auth/reseller/login", authLimiter, async (req, res) => {
  const code = String(req.body?.code || "").trim().toUpperCase();
  if (code.length < 8 || code.length > 80) {
    await recordSecurityEvent({ actorRole: "anonymous", eventType: "reseller_login_failed", targetType: "system", metadata: { reason: "invalid_code_format", ip: req.haxClientIp || requestClientIp(req) } });
    const submitted = String(req.body?.code || "");
    recordSecurityAttack(req, {
      category: "reseller_login_failed", severity: "low", indicators: ["invalid_reseller_code_format"],
      clientType: "browser_or_unknown", keySuffix: submitted.replace(/[^A-Za-z0-9]/g, "").slice(-4),
      keyFingerprint: submitted ? sha256(submitted).slice(0, 20) : "", username: ""
    }, 401, "HAX_RESELLER").catch(() => {});
    return res.status(401).json({ error: "رمز الموزع غير صحيح." });
  }
  const store = await readStore();
  if (store.settings.maintenance.reseller) return res.status(503).json({ error: "لوحة الموزعين تحت الصيانة حالياً." });
  const reseller = store.resellers.find(item => item.codeHash === sha256(code));
  if (!reseller) {
    await recordSecurityEvent({ actorRole: "anonymous", eventType: "reseller_login_failed", targetType: "system", metadata: { reason: "unknown_reseller_code", ip: req.haxClientIp || requestClientIp(req) } });
    recordSecurityAttack(req, {
      category: "reseller_login_failed", severity: "low", indicators: ["unknown_reseller_code"],
      clientType: "browser_or_unknown", keySuffix: code.replace(/[^A-Za-z0-9]/g, "").slice(-4),
      keyFingerprint: sha256(code).slice(0, 20), username: ""
    }, 401, "HAX_RESELLER").catch(() => {});
    return res.status(401).json({ error: "رمز الموزع غير صحيح." });
  }
  await recordSecurityEvent({ actorRole: "reseller", actorId: reseller.id, eventType: "reseller_login_success", targetType: "reseller", targetId: reseller.id });
  return res.json({ token: issueToken(reseller.id, "reseller"), role: "reseller", expiresIn: 28800 });
});



async function getGithubSubscriptionFile(filename) {
  if (!SUPPORTED_SUBSCRIPTION_FILES.has(filename)) throw new Error("SUBSCRIPTION_FILE_UNSUPPORTED");
  if (!GITHUB_CONFIG_TOKEN) {
    const error = new Error("GITHUB_CONFIG_TOKEN_MISSING");
    error.code = "GITHUB_CONFIG_TOKEN_MISSING";
    throw error;
  }
  const url = "https://api.github.com/repos/" + SUBSCRIPTION_CONFIG_GITHUB_REPO +
    "/contents/" + encodeURIComponent(filename) + "?ref=" + encodeURIComponent(SUBSCRIPTION_CONFIG_GITHUB_BRANCH);
  const response = await fetch(url, {
    headers: {
      Authorization: "Bearer " + GITHUB_CONFIG_TOKEN,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "HAX-NON-ROOT-subscription-config"
    },
    signal: AbortSignal.timeout(15000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.sha || typeof data.content !== "string") {
    const error = new Error("تعذر قراءة الملف من المصدر الاحتياطي (HTTP " + response.status + ").");
    error.code = "GITHUB_CONFIG_READ_FAILED";
    throw error;
  }
  const content = Buffer.from(data.content.replace(/\s/g, ""), "base64");
  return { sha: data.sha, content, size: content.length, source: "github" };
}

async function getGithubSubscriptionConfig() {
  try {
    const content = await fs.readFile(SUBSCRIPTION_CONFIG_ACTIVE_FILE);
    return { sha: null, content, size: content.length, source: "railway_persistent" };
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  return getGithubSubscriptionFile(SUBSCRIPTION_CONFIG_GITHUB_PATH);
}

async function saveEncryptedSubscriptionConfigBackup(content) {
  const key = backupEncryptionKey();
  if (!key) {
    const error = new Error("BACKUP_ENCRYPTION_KEY_MISSING");
    error.code = "BACKUP_ENCRYPTION_KEY_MISSING";
    throw error;
  }
  await fs.mkdir(SUBSCRIPTION_CONFIG_BACKUP_DIR, { recursive: true });
  const stamp = new Date().toISOString().replace(/[^0-9TZ-]/g, "-");
  const id = "hax-7way-backup-" + stamp + "-" + crypto.randomBytes(4).toString("hex") + ".bin.gz.enc";
  const encrypted = encryptBackup(Buffer.isBuffer(content) ? content : Buffer.from(content), key);
  const file = path.join(SUBSCRIPTION_CONFIG_BACKUP_DIR, id);
  await fs.writeFile(file, encrypted, { flag: "wx", mode: 0o600 });
  const names = (await fs.readdir(SUBSCRIPTION_CONFIG_BACKUP_DIR))
    .filter(name => /^hax-7way-backup-[A-Za-z0-9_.-]+\.(?:json|bin)\.gz\.enc$/.test(name))
    .sort()
    .reverse();
  for (const old of names.slice(10)) {
    await fs.unlink(path.join(SUBSCRIPTION_CONFIG_BACKUP_DIR, old)).catch(() => {});
  }
  return id;
}

app.get("/api/admin/subscription-config/status", requireAuth("admin"), securityLimiter, async (_req, res) => {
  try {
    const current = await getGithubSubscriptionConfig();
    res.setHeader("Cache-Control", "no-store");
    res.json({
      ok: true, repository: SUBSCRIPTION_CONFIG_GITHUB_REPO,
      path: SUBSCRIPTION_CONFIG_GITHUB_PATH, branch: SUBSCRIPTION_CONFIG_GITHUB_BRANCH,
      sizeBytes: current.size, sha: current.sha, source: current.source
    });
  } catch (error) {
    res.status(503).json({ error: error.message || "تعذر قراءة حالة ملف الاشتراك." });
  }
});

app.put("/api/admin/subscription-config", requireAuth("admin"), securityLimiter,
  express.raw({ type: "application/octet-stream", limit: SUBSCRIPTION_CONFIG_MAX_BYTES }),
  async (req, res) => {
    try {
      const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (!raw.length) return res.status(400).json({ error: "الملف فارغ." });
      if (raw.length > SUBSCRIPTION_CONFIG_MAX_BYTES) return res.status(413).json({ error: "حجم الملف يتجاوز 4 ميغابايت." });

      let parsedConfig;
      try {
        const decoded = new TextDecoder("utf-8", { fatal: true }).decode(raw);
        parsedConfig = JSON.parse(decoded);
      } catch {
        return res.status(400).json({ error: "ملف 7WAY.json ليس JSON صالحاً بترميز UTF-8." });
      }
      if (!parsedConfig || typeof parsedConfig !== "object" || Array.isArray(parsedConfig) ||
          !Array.isArray(parsedConfig.inbounds) || parsedConfig.inbounds.length < 1 ||
          !Array.isArray(parsedConfig.outbounds) || parsedConfig.outbounds.length < 1 ||
          !parsedConfig.outbounds.some(item => item && typeof item === "object" &&
            typeof item.protocol === "string" && item.protocol.length > 0)) {
        return res.status(400).json({ error: "بنية 7WAY.json غير صالحة: inbounds/outbounds مطلوبة." });
      }

      const decodeHeader = (value, fallback) => {
        try { return decodeURIComponent(String(value || "")) || fallback; }
        catch { return fallback; }
      };
      const originalFilename = decodeHeader(req.get("x-hax-original-filename"), "uploaded-file.bin")
        .replace(/[\\/\u0000-\u001f]/g, "_").slice(0, 160);
      const originalMimeType = decodeHeader(req.get("x-hax-original-mime-type"), "application/octet-stream")
        .replace(/[\u0000-\u001f]/g, "").slice(0, 120);
      if (originalFilename.toLowerCase() !== "7way.json") {
        return res.status(400).json({ error: "يجب أن يكون اسم الملف 7WAY.json." });
      }

      const current = await getGithubSubscriptionConfig();
      const backupId = await saveEncryptedSubscriptionConfigBackup(current.content);

      await fs.mkdir(SUBSCRIPTION_CONFIG_ACTIVE_DIR, { recursive: true });
      const temporaryFile = SUBSCRIPTION_CONFIG_ACTIVE_FILE + "." + crypto.randomBytes(6).toString("hex") + ".tmp";
      try {
        await fs.writeFile(temporaryFile, raw, { flag: "wx", mode: 0o600 });
        await fs.rename(temporaryFile, SUBSCRIPTION_CONFIG_ACTIVE_FILE);
      } catch (writeError) {
        await fs.unlink(temporaryFile).catch(() => {});
        throw writeError;
      }

      await recordSecurityEvent({
        actorRole: "admin", actorId: req.auth.sub,
        eventType: "subscription_config_replaced",
        targetType: "settings",
        targetId: "7WAY.json",
        metadata: { sizeBytes: raw.length, source: "admin_dashboard", storage: "railway_persistent" }
      });
      res.setHeader("Cache-Control", "no-store");
      return res.json({
        ok: true, message: "تم استبدال محتوى 7WAY.json وحفظه على التخزين الدائم.",
        repository: SUBSCRIPTION_CONFIG_GITHUB_REPO, path: SUBSCRIPTION_CONFIG_GITHUB_PATH,
        branch: SUBSCRIPTION_CONFIG_GITHUB_BRANCH, originalFilename, originalMimeType,
        sizeBytes: raw.length, source: "railway_persistent", backupId, commitSha: null
      });
    } catch (error) {
      const status = error.statusCode === 413 ? 413 : (error.message === "الملف فارغ." ? 400 : 503);
      return res.status(status).json({ error: error.message || "تعذر حفظ الملف." });
    }
  }
);

app.get("/api/admin/security/overview", requireAuth("admin"), securityLimiter, async (_req, res) => {
  const store = await readStore();
  const now = Date.now();
  const expired = key => {
    const status = licenseStatus(key, store.settings.maintenance.client ? store.settings.maintenance.clientStartedAt : null);
    return status.expired;
  };
  const backups = await listSecurityBackups().catch(() => []);
  const recentEvents = (store.auditLogs || []).filter(item => Date.parse(item.at || "") >= now - 24 * 60 * 60 * 1000);
  const failed = recentEvents.filter(item =>
    /failed|invalid|locked|mismatch|distribution_banned/.test(item.eventType)
  ).length;
  res.json({
    keys: store.keys.length,
    activeKeys: store.keys.filter(key => key.isActive !== false && key.banReason !== "subscription_distribution" && !expired(key)).length,
    expiredKeys: store.keys.filter(expired).length,
    bannedKeys: store.keys.filter(key => key.banReason === "subscription_distribution").length,
    deviceBound: store.activations.filter(item => Boolean(item.subscriptionHwidHash)).length,
    notDeviceBound: store.activations.filter(item => !item.subscriptionHwidHash).length,
    recentFailedAttempts: failed,
    auditCount: (store.auditLogs || []).length,
    telegramConfigured: telegramConfigured(),
    backupConfigured: Boolean(backupEncryptionKey()),
    backupRetention: BACKUP_RETENTION,
    latestBackup: backups[0] || null
  });
});

app.get("/api/admin/security/events", requireAuth("admin"), securityLimiter, async (req, res) => {
  const store = await readStore();
  const limit = Math.min(200, Math.max(1, Number.parseInt(req.query.limit, 10) || 50));
  const before = req.query.before ? Date.parse(String(req.query.before)) : Infinity;
  const events = (store.auditLogs || [])
    .filter(item => Number.isFinite(Date.parse(item.at || "")) && Date.parse(item.at) < before)
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
    .slice(0, limit);
  res.json({ events, nextBefore: events.length === limit ? events[events.length - 1].at : null });
});

app.get("/api/admin/security/devices", requireAuth("admin"), securityLimiter, async (_req, res) => {
  const store = await readStore();
  const devices = store.keys.slice().sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt))).map(key => {
    const activation = store.activations.find(item => item.keyId === key.id) || null;
    const reseller = store.resellers.find(item => item.id === key.resellerId);
    const status = licenseStatus(key, store.settings.maintenance.client ? store.settings.maintenance.clientStartedAt : null);
    return {
      id: key.id,
      keySuffix: String(key.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4).toUpperCase(),
      resellerLabel: reseller ? reseller.label : "الإدارة",
      status: key.banReason === "subscription_distribution" ? "BANNED" : (key.isActive === false ? "STOPPED" : status.status),
      deviceModel: activation ? (activation.deviceModel || "غير معروف") : null,
      platform: activation ? (activation.devicePlatform || "") : null,
      activatedAt: activation ? activation.activatedAt : null,
      happHwidBound: Boolean(activation && activation.subscriptionHwidHash),
      happHwidBoundAt: activation ? activation.subscriptionHwidBoundAt || null : null,
      lastSeenAt: activation ? activation.lastSeenAt || null : null,
      lastHappSeenAt: activation ? activation.lastHappSeenAt || null : null,
      distributionAttemptAt: key.distributionAttempt?.attemptedAt || key.bannedAt || null,
      distributionBanned: key.banReason === "subscription_distribution"
    };
  });
  res.json({ devices });
});

app.post("/api/admin/security/keys/:id/unlink", requireAuth("admin"), securityLimiter, async (req, res) => {
  const result = await mutateStore(store => unlinkKey(store, req.params.id));
  if (!result) return res.status(404).json({ error: "المفتاح غير موجود." });
  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub, eventType: "key_device_unlinked",
    targetType: "key", targetId: req.params.id,
    metadata: { keySuffix: String(result.key.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4), count: result.removed }
  });
  res.json({ ok: true, unlinkedDevices: result.removed, message: "تم إلغاء ربط الجهاز وإبطال رابط Happ القديم." });
});

app.post("/api/admin/security/backup", requireAuth("admin"), securityLimiter, async (req, res) => {
  try {
    const backup = await createEncryptedSecurityBackup("manual");
    await recordSecurityEvent({
      actorRole: "admin", actorId: req.auth.sub, eventType: "manual_backup_created",
      targetType: "backup", targetId: backup.id,
      metadata: { backupId: backup.id, sizeBytes: backup.sizeBytes }
    });
    res.status(201).json({ ok: true, backup });
  } catch (error) {
    const missing = error.code === "BACKUP_ENCRYPTION_KEY_MISSING";
    res.status(missing ? 503 : 500).json({
      error: missing ? "أضف BACKUP_ENCRYPTION_KEY بطول 64 حرفاً سداسياً لتفعيل النسخ الاحتياطي المشفّر." : "تعذر إنشاء النسخة الاحتياطية."
    });
  }
});

app.get("/api/admin/security/backup/list", requireAuth("admin"), securityLimiter, async (_req, res) => {
  const backups = await listSecurityBackups().catch(() => []);
  res.json({ backups, configured: Boolean(backupEncryptionKey()), retention: BACKUP_RETENTION });
});

app.get("/api/admin/security/backup/:id/download", requireAuth("admin"), securityLimiter, async (req, res) => {
  const id = String(req.params.id || "");
  if (!isSafeBackupId(id)) {
    return res.status(400).json({ error: "معرّف النسخة غير صالح." });
  }
  try {
    const filename = path.join(BACKUP_DIR, id);
    await fs.access(filename);
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Content-Disposition", 'attachment; filename="' + id + '"');
    res.setHeader("Cache-Control", "no-store");
    return res.sendFile(filename);
  } catch {
    return res.status(404).json({ error: "النسخة الاحتياطية غير موجودة." });
  }
});

app.post("/api/admin/security/backup/:id/restore", requireAuth("admin"), securityLimiter, async (req, res) => {
  if (req.body?.confirm !== "RESTORE") return res.status(400).json({ error: "اكتب RESTORE في خانة التأكيد لإتمام الاستعادة." });
  const id = String(req.params.id || "");
  if (!isSafeBackupId(id)) {
    return res.status(400).json({ error: "معرّف النسخة غير صالح." });
  }
  const key = backupEncryptionKey();
  if (!key) return res.status(503).json({ error: "مفتاح تشفير النسخ الاحتياطية غير مضبوط." });
  try {
    const encrypted = await fs.readFile(path.join(BACKUP_DIR, id));
    const restored = JSON.parse(decryptBackup(encrypted, key).toString("utf8"));
    if (!restored || !Array.isArray(restored.keys) || !Array.isArray(restored.activations) ||
        !Array.isArray(restored.resellers) || !restored.settings || typeof restored.settings !== "object") {
      return res.status(400).json({ error: "محتوى النسخة غير صالح." });
    }
    const beforeRestore = await createEncryptedSecurityBackup("pre-restore");
    await mutateStore(store => {
      for (const name of Object.keys(store)) delete store[name];
      Object.assign(store, restored);
      if (!Array.isArray(store.auditLogs)) store.auditLogs = [];
    });
    await recordSecurityEvent({
      actorRole: "admin", actorId: req.auth.sub, eventType: "backup_restored",
      targetType: "backup", targetId: id, metadata: { backupId: id }
    });
    res.json({ ok: true, restored: id, safetyBackup: beforeRestore.id });
  } catch {
    res.status(400).json({ error: "تعذر قراءة النسخة. تحقق من صحتها ومن مفتاح التشفير." });
  }
});

app.get("/api/admin/security/health", requireAuth("admin"), securityLimiter, async (_req, res) => {
  let volumeWritable = false;
  try {
    await fs.mkdir(path.dirname(DATA_FILE), { recursive: true });
    const probe = path.join(path.dirname(DATA_FILE), ".hax-health-" + crypto.randomBytes(6).toString("hex"));
    await fs.writeFile(probe, "ok", { flag: "wx", mode: 0o600 });
    await fs.unlink(probe);
    volumeWritable = true;
  } catch {}
  const backups = await listSecurityBackups().catch(() => []);
  res.json({
    ok: volumeWritable,
    api: "online",
    dataVolumeWritable: volumeWritable,
    dataFileReadable: await fs.access(DATA_FILE).then(() => true).catch(() => false),
    telegramConfigured: telegramConfigured(),
    backupConfigured: Boolean(backupEncryptionKey()),
    backupCount: backups.length,
    latestBackup: backups[0] || null,
    checkedAt: new Date().toISOString()
  });
});

app.use(securityRequestAudit);

app.get("/api/public/site/visit", publicSiteVisitLimiter, publicSiteProxyGate, async (req, res, next) => {
  try {
    const visitorId = String(req.get("x-hax-visitor-id") || "").trim();
    if (!/^[A-Za-z0-9_-]{16,128}$/.test(visitorId)) {
      return res.status(400).json({ error: "معرّف الزيارة غير صالح." });
    }
    const visitorHash = sha256(visitorId);
    const now = new Date().toISOString();
    const nowMs = Date.now();
    const userAgent = String(req.get("x-hax-client-ua") || req.get("user-agent") || "").slice(0, 240);
    const deviceModel = inferDeviceFromUserAgent(userAgent);
    const platform = String(
      req.get("x-hax-client-platform") || req.get("sec-ch-ua-platform") ||
      ((userAgent.match(/Android|Windows|iPhone|iPad|Mac OS|Linux/i) || ["غير معروف"])[0])
    ).replace(/["<>]/g, "").slice(0, 60);
    const page = String(req.get("x-hax-page") || "/").replace(/[<>\\u0000-\\u001f]/g, "").slice(0, 180);
    const referrer = String(req.get("referer") || "").slice(0, 300);

    // A pre-existing IP or visitor-identity ban always wins, including after
    // the visitor turns a VPN off and returns to the original public IP.
    const previousStore = await readStore();
    const existingBan = isSiteBanMatch(previousStore, req.haxSiteIp, visitorHash);
    if (existingBan) {
      return res.status(403).json({
        blocked: true, reason: "site_ip_banned",
        error: "هذا العنوان محظور مسبقاً من موقع HAX_NON_ROOT. إيقاف VPN لا يرفع الحظر الأصلي."
      });
    }

    const vpn = await inspectVpnIp(req.haxSiteIp, userAgent);
    const result = await mutateStore(store => {
      const banned = isSiteBanMatch(store, req.haxSiteIp, visitorHash);
      if (banned) return { blocked: true, reason: "site_ip_banned" };

      let visitor = store.siteVisitors.find(item => item.visitorHash === visitorHash);
      const isNewVisitor = !visitor;
      const previousIp = String(visitor?.ip || "");
      const previousSeen = Date.parse(visitor?.lastSeenAt || "");
      const isNewSession = !visitor || !Number.isFinite(previousSeen) || nowMs - previousSeen >= 30 * 60 * 1000;
      const ipChanged = Boolean(visitor && previousIp && previousIp !== req.haxSiteIp);

      if (!visitor) {
        visitor = {
          id: newId(), visitorHash, ip: req.haxSiteIp,
          firstSeenAt: now, lastSeenAt: now, visitCount: 1,
          userAgent, deviceModel, platform, page, referrer
        };
        store.siteVisitors.unshift(visitor);
      } else {
        if (isNewSession) visitor.visitCount = Math.min(1000000, Number(visitor.visitCount || 0) + 1);
        visitor.ip = req.haxSiteIp;
        visitor.lastSeenAt = now;
        visitor.userAgent = userAgent || visitor.userAgent;
        visitor.deviceModel = deviceModel || visitor.deviceModel;
        visitor.platform = platform || visitor.platform;
        visitor.page = page || visitor.page;
        visitor.referrer = referrer || visitor.referrer;
      }

      if (vpn.checked) {
        visitor.vpnDetected = vpn.isVpn === true;
        visitor.vpnVerdict = String(vpn.verdict || "unknown").slice(0, 40);
        visitor.vpnScore = Number(vpn.score || 0);
        visitor.vpnProvider = String(vpn.provider || "").slice(0, 100);
        visitor.vpnCheckedAt = now;
      }

      if (vpn.isVpn) {
        const recentEvent = store.securityAttacks.find(item =>
          item.category === "vpn_detected" && item.ip === req.haxSiteIp &&
          Date.now() - Date.parse(item.at || "") < VPN_CHECK_CACHE_MS
        );
        if (!recentEvent) {
          store.securityAttacks.unshift({
            id: newId(), at: now, ip: req.haxSiteIp, source: "Nacer_Website",
            category: "vpn_detected", severity: "high",
            indicators: (vpn.signals || ["vpn_ip_intelligence"]).slice(0, 8),
            method: "GET", route: page, statusCode: 403,
            userAgent, deviceModel, platform, origin: String(req.get("origin") || "").slice(0, 180),
            referrer, clientType: "browser_or_unknown", keySuffix: "",
            keyFingerprint: "", attemptedUsername: ""
          });
        }
      }

      // Associate visits with a key only through this browser's private visitor-cookie hash.
      const activation = store.activations.find(item => item.visitorHash === visitorHash) || null;
      const key = activation ? store.keys.find(item => item.id === activation.keyId) : null;
      const reseller = key?.resellerId ? store.resellers.find(item => item.id === key.resellerId) : null;

      let visitEvent = null;
      if (isNewVisitor || isNewSession || ipChanged) {
        visitEvent = {
          id: newId(), at: now, ip: req.haxSiteIp, source: "Nacer_Website",
          category: "site_visit", severity: "info",
          indicators: [
            ...(isNewVisitor ? ["first_seen_device"] : []),
            ...(isNewSession ? ["new_visit_session"] : []),
            ...(ipChanged ? ["visitor_ip_changed"] : []),
            ...(vpn.isVpn ? ["vpn_detected"] : [])
          ],
          method: "GET", route: page, statusCode: vpn.isVpn ? 403 : 200,
          userAgent, deviceModel, platform,
          origin: String(req.get("origin") || "").slice(0, 180), referrer,
          clientType: "browser_or_unknown",
          keySuffix: key ? String(key.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4).toUpperCase() : "",
          keyFingerprint: key ? sha256(normalizeLicenseCode(key.code)).slice(0, 20) : "",
          attemptedKey: key ? String(key.code) : "",
          matchedKeyId: key?.id || "",
          keyOwner: key ? (reseller?.label || "الإدارة") : "",
          registeredDeviceModel: String(activation?.deviceModel || "").slice(0, 100),
          registeredDevicePlatform: String(activation?.devicePlatform || "").slice(0, 50),
          attemptedUsername: "",
          visitorHash,
          visitCount: visitor.visitCount,
          vpnDetected: vpn.isVpn === true,
          vpnVerdict: String(vpn.verdict || "not_checked")
        };
        store.securityAttacks.unshift(visitEvent);
      }

      store.siteVisitors = store.siteVisitors.slice(0, 10000);
      store.securityAttacks = store.securityAttacks.slice(0, 20000);
      return {
        blocked: false, vpnBlocked: vpn.isVpn === true,
        visitorId: visitor.id, visitCount: visitor.visitCount,
        visitEvent
      };
    });

    if (result.blocked) {
      return res.status(403).json({
        blocked: true, reason: "site_ip_banned",
        error: "هذا العنوان محظور مسبقاً من موقع HAX_NON_ROOT. إيقاف VPN لا يرفع الحظر الأصلي."
      });
    }
    if (result.visitEvent) sendAttackTelegramAlert(result.visitEvent).catch(() => {});
    if (result.vpnBlocked) {
      return res.status(403).json({
        blocked: true, reason: "vpn_required", error: VPN_BLOCK_MESSAGE,
        vpn: true, verdict: vpn.verdict, score: vpn.score
      });
    }
    res.setHeader("Cache-Control", "no-store");
    return res.json({ ok: true, visitorId: result.visitorId, visitCount: result.visitCount });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/site/overview", requireAuth("admin"), securityLimiter, async (_req, res) => {
  const store = await readStore();
  const now = Date.now();
  const todayStart = new Date(); todayStart.setUTCHours(0, 0, 0, 0);
  const recent = store.siteVisitors.filter(item => Date.parse(item.lastSeenAt || "") >= now - 24 * 60 * 60 * 1000);
  res.json({
    uniqueVisitors: store.siteVisitors.length,
    visits: store.siteVisitors.reduce((sum, item) => sum + Math.max(1, Number(item.visitCount || 1)), 0),
    visitorsToday: store.siteVisitors.filter(item => Date.parse(item.lastSeenAt || "") >= todayStart.getTime()).length,
    visitorsLast24Hours: recent.length,
    bannedIps: store.siteBans.filter(item => isActiveSiteBan(item) && item.ip).length,
    bannedVisitors: store.siteBans.filter(item => isActiveSiteBan(item) && item.visitorHash).length,
    attackEvents: store.securityAttacks.length,
    severeAttacks: store.securityAttacks.filter(item => item.severity === "critical" || item.severity === "high").length,
    lastVisitAt: store.siteVisitors.reduce((latest, item) => {
      const stamp = Date.parse(item.lastSeenAt || "");
      return Number.isFinite(stamp) && stamp > latest ? stamp : latest;
    }, 0) || null
  });
});

app.get("/api/admin/site/visitors", requireAuth("admin"), securityLimiter, async (req, res) => {
  const store = await readStore();
  const limit = Math.min(100, Math.max(1, Number.parseInt(req.query.limit, 10) || 30));
  const search = String(req.query.search || "").trim().toLowerCase();
  const visitors = store.siteVisitors
    .filter(item => !search || String(item.ip || "").toLowerCase().includes(search) ||
      String(item.userAgent || "").toLowerCase().includes(search))
    .sort((a, b) => Date.parse(b.lastSeenAt || "") - Date.parse(a.lastSeenAt || ""))
    .slice(0, limit)
    .map(({ visitorHash, ...item }) => ({
      ...item,
      isBanned: store.siteBans.some(ban => isActiveSiteBan(ban) &&
        (ban.ip === item.ip || ban.visitorHash === visitorHash))
    }));
  res.json({ visitors });
});

app.get("/api/private/security/access", siteAccessGate, async (req, res, next) => {
  try {
    const blocked = await isClientBlocked(req.haxSiteIp, req.haxVisitorHash);
    res.setHeader("Cache-Control", "no-store");
    if (blocked) return res.status(403).json({ allowed: false, blocked: true });

    if (req.haxVisitorHash) {
      const now = new Date().toISOString();
      const userAgent = String(req.get("x-hax-client-ua") || req.get("user-agent") || "").slice(0, 240);
      const page = String(req.get("x-hax-site-path") || "/").replace(/[<>\\u0000-\\u001f]/g, "").slice(0, 180);
      const referrer = String(req.get("referer") || "").slice(0, 240);
      await mutateStore(store => {
        let visitor = store.siteVisitors.find(item => item.visitorHash === req.haxVisitorHash);
        if (!visitor) {
          visitor = {
            id: newId(), visitorHash: req.haxVisitorHash, ip: req.haxSiteIp,
            firstSeenAt: now, lastSeenAt: now, visitCount: 1,
            userAgent, page, referrer
          };
          store.siteVisitors.unshift(visitor);
        } else {
          const previous = Date.parse(visitor.lastSeenAt || "");
          if (!Number.isFinite(previous) || Date.now() - previous >= 30 * 60 * 1000) {
            visitor.visitCount = Math.min(1000000, Number(visitor.visitCount || 0) + 1);
          }
          visitor.ip = req.haxSiteIp;
          visitor.lastSeenAt = now;
          visitor.userAgent = userAgent || visitor.userAgent;
          visitor.page = page || visitor.page;
          visitor.referrer = referrer || visitor.referrer;
        }
        store.siteVisitors = store.siteVisitors.slice(0, 10000);
      });
    }
    return res.json({ allowed: true, blocked: false });
  } catch (error) { next(error); }
});

app.post("/api/private/security/report", siteProxyGate, async (req, res, next) => {
  try {
    const categories = new Set(["command_injection", "sql_injection", "xss", "path_traversal",
      "automated_scanner_probe", "script_or_cli_access", "authentication_attempt", "admin_login_failed"]);
    const category = String(req.body?.category || "");
    if (!categories.has(category)) return res.status(400).json({ error: "نوع الحدث غير صالح." });
    const severity = ["info", "low", "medium", "high", "critical"].includes(req.body?.severity)
      ? req.body.severity : "low";
    const indicators = Array.isArray(req.body?.indicators)
      ? req.body.indicators.map(value => String(value).slice(0, 50)).slice(0, 8) : [];
    const fakeReq = {
      haxClientIp: req.haxSiteIp,
      haxVisitorHash: req.haxVisitorHash,
      method: String(req.body?.method || "GET").slice(0, 12),
      originalUrl: String(req.body?.route || "/").slice(0, 180),
      path: String(req.body?.route || "/").slice(0, 180),
      body: {},
      get(name) {
        const values = {
          "user-agent": req.body?.userAgent,
          "sec-ch-ua-platform": req.body?.platform,
          "sec-ch-ua-model": req.body?.deviceModel,
          "origin": req.body?.origin,
          "referer": req.body?.referrer
        };
        return String(values[String(name).toLowerCase()] || "");
      }
    };
    const detection = {
      category, severity, indicators,
      clientType: String(req.body?.clientType || "browser_or_unknown").slice(0, 40),
      keySuffix: String(req.body?.keySuffix || "").replace(/[^A-Za-z0-9]/g, "").slice(-4),
      keyFingerprint: String(req.body?.keyFingerprint || "").replace(/[^A-Fa-f0-9]/g, "").slice(0, 20),
      username: String(req.body?.attemptedUsername || "").replace(/[<>\\u0000-\\u001f]/g, "").slice(0, 80)
    };
    const event = await recordSecurityAttack(fakeReq, detection, Number(req.body?.statusCode || 0), "HAX_PASSWORD");
    res.status(201).json({ ok: true, eventId: event?.id || null });
  } catch (error) { next(error); }
});

app.get("/api/private/security/attacks", siteProxyGate, async (_req, res) => {
  const store = await readStore();
  const attacks = store.securityAttacks.slice(0, 200).map(({ visitorHash, ...item }) => item);
  res.json({ attacks, total: store.securityAttacks.length });
});

app.get("/api/private/security/bans", siteProxyGate, async (_req, res) => {
  const store = await readStore();
  res.json({ bans: store.siteBans.filter(isActiveSiteBan).sort((a, b) => Date.parse(b.createdAt || "") - Date.parse(a.createdAt || "")) });
});

app.post("/api/private/security/ban", siteProxyGate, async (req, res) => {
  const ip = String(req.body?.ip || "").trim();
  const reason = String(req.body?.reason || "حظر من لوحة الإدارة").replace(/[<>\\u0000-\\u001f]/g, "").slice(0, 180);
  if (!net.isIP(ip)) return res.status(400).json({ error: "عنوان IP غير صالح." });
  const result = await mutateStore(store => {
    const existing = store.siteBans.find(item => isActiveSiteBan(item) && item.ip === ip);
    if (existing) return existing;
    const ban = { id: newId(), type: "manual", ip, reason, active: true,
      createdAt: new Date().toISOString(), actorId: "HAX_PASSWORD" };
    store.siteBans.unshift(ban);
    return ban;
  });
  res.json({ ok: true, ban: result });
});

app.delete("/api/private/security/bans/:id", siteProxyGate, async (req, res) => {
  const result = await mutateStore(store => {
    const ban = store.siteBans.find(item => item.id === req.params.id && item.active !== false);
    if (!ban) return null;
    ban.active = false; ban.revokedAt = new Date().toISOString(); ban.revokedBy = "HAX_PASSWORD";
    return { ip: ban.ip };
  });
  if (!result) return res.status(404).json({ error: "الحظر غير موجود." });
  res.json({ ok: true, ip: result.ip });
});

const KEY_EXPIRED_CUSTOM_MESSAGE = "Votre clé a expiré. Veuillez en acheter une nouvelle ⛔";

function applyKeyExpiredMessage(key, actorId) {
  if (key.banReason === "subscription_distribution") {
    return { error: "هذا المفتاح محظور بسبب مشاركة الاشتراك ولا يمكن تغيير سبب الحظر بهذه العملية." };
  }
  // Migrate keys affected by the previous security-button implementation.
  if (key.banReason === "security_admin_ban") {
    key.isActive = true;
    delete key.banReason;
    delete key.bannedAt;
    delete key.securityBanReason;
  }
  key.accessMessageBlocked = true;
  key.accessMessage = KEY_EXPIRED_CUSTOM_MESSAGE;
  key.accessMessageSetAt = new Date().toISOString();
  key.accessMessageSetBy = String(actorId || "admin");
  return { key };
}

app.get("/api/admin/security/attacks", requireAuth("admin"), securityLimiter, async (req, res) => {
  const store = await readStore();
  const limit = Math.min(200, Math.max(1, Number.parseInt(req.query.limit, 10) || 100));
  const attacks = store.securityAttacks.slice(0, limit).map(({ visitorHash, ...item }) => ({
    ...item, banned: store.siteBans.some(ban => isActiveSiteBan(ban) && ban.ip === item.ip)
  }));
  res.json({ attacks, total: store.securityAttacks.length });
});

app.post("/api/admin/security/attacks/:id/ban-key", requireAuth("admin"), securityLimiter, async (req, res, next) => {
  try {
    const result = await mutateStore(store => {
      const attack = store.securityAttacks.find(item => item.id === req.params.id);
      if (!attack) return null;
      let key = attack.matchedKeyId
        ? store.keys.find(item => item.id === attack.matchedKeyId)
        : null;
      if (!key && attack.keyFingerprint) {
        key = store.keys.find(item => sha256(normalizeLicenseCode(item.code)).slice(0, 20) === attack.keyFingerprint);
      }
      if (!key) return { error: "لا يوجد مفتاح معروف مرتبط بهذا الحدث." };
      const applied = applyKeyExpiredMessage(key, req.auth.sub);
      if (applied.error) return applied;
      attack.expiryMessageSetAt = key.accessMessageSetAt;
      attack.expiryMessageKeyId = key.id;
      const reseller = key.resellerId ? store.resellers.find(item => item.id === key.resellerId) : null;
      return { id: key.id, code: key.code, owner: reseller?.label || "الإدارة", accessMessage: key.accessMessage, isActive: key.isActive !== false };
    });
    if (!result) return res.status(404).json({ error: "سجل التنبيه غير موجود." });
    if (result.error) return res.status(409).json({ error: result.error });
    await recordSecurityEvent({
      actorRole: "admin", actorId: req.auth.sub,
      eventType: "key_expiry_message_set", targetType: "key", targetId: result.id,
      metadata: { keySuffix: String(result.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4), reason: "custom_expired_message" },
      notify: false
    });
    return res.json({
      ok: true, keyId: result.id, code: result.code, owner: result.owner,
      isActive: result.isActive, message: "تم ربط المفتاح برسالة انتهاء الصلاحية دون تغيير حالة تفعيله.",
      accessMessage: result.accessMessage
    });
  } catch (error) { next(error); }
});

app.post("/api/admin/security/attacks/:id/ban", requireAuth("admin"), securityLimiter, async (req, res, next) => {
  try {
    const result = await mutateStore(store => {
      const attack = store.securityAttacks.find(item => item.id === req.params.id);
      if (!attack) return null;
      const ip = String(attack.ip || "").trim();
      if (!net.isIP(ip)) return { error: "لا يوجد عنوان IP صالح لهذا الحدث." };
      const reason = "حظر دائم من تنبيه أمني: " + String(attack.category || "محاولة مشبوهة").slice(0, 100);
      let ban = store.siteBans.find(item => isActiveSiteBan(item) && item.ip === ip);
      const created = !ban;
      if (!ban) {
        ban = {
          id: newId(), type: "manual_attack", ip,
          visitorHash: attack.visitorHash || undefined,
          reason, active: true, createdAt: new Date().toISOString(),
          actorId: String(req.auth.sub || "admin")
        };
        store.siteBans.unshift(ban);
        store.siteBans = store.siteBans.slice(0, 5000);
      } else {
        ban.type = "manual_attack";
        ban.reason = reason;
        ban.active = true;
        delete ban.expiresAt;
      }
      attack.manualBannedAt = new Date().toISOString();
      attack.manualBanId = ban.id;
      return { ban, ip, created };
    });
    if (!result) return res.status(404).json({ error: "سجل المحاولة غير موجود." });
    if (result.error) return res.status(400).json({ error: result.error });
    await recordSecurityEvent({
      actorRole: "admin", actorId: req.auth.sub,
      eventType: "site_ip_banned", targetType: "ip",
      targetId: sha256(result.ip).slice(0, 16),
      metadata: { reason: result.ban.reason, source: "telegram_security_alert" }
    });
    return res.status(result.created ? 201 : 200).json({
      ok: true, permanent: true, ip: result.ip, ban: result.ban,
      message: "تم حظر عنوان IP بشكل دائم."
    });
  } catch (error) { next(error); }
});

app.get("/api/public/site/access-check", publicSiteProxyGate, async (req, res, next) => {
  try {
    const blocked = await isClientBlocked(req.haxSiteIp, req.haxVisitorHash);
    res.setHeader("Cache-Control", "no-store");
    if (blocked) return res.status(403).json({ allowed: false, blocked: true, reason: "site_ip_banned", error: "تم حظر هذا الاتصال من موقع HAX_NON_ROOT." });
    const vpn = await inspectVpnIp(req.haxSiteIp, req.get("x-hax-client-ua") || req.get("user-agent"));
    if (vpn.checked) await saveVpnCheckForRequest(req, vpn);
    if (vpn.isVpn) return res.status(403).json({ allowed: false, blocked: true, reason: "vpn_required", error: VPN_BLOCK_MESSAGE });
    return res.json({ allowed: true });
  } catch (error) { next(error); }
});

app.get("/api/admin/site/bans", requireAuth("admin"), securityLimiter, async (_req, res) => {
  const store = await readStore();
  const bans = store.siteBans
    .filter(item => isActiveSiteBan(item))
    .sort((a, b) => Date.parse(b.createdAt || "") - Date.parse(a.createdAt || ""));
  res.json({ bans });
});

app.get("/api/admin/site/blocked-devices", requireAuth("admin"), securityLimiter, async (_req, res) => {
  const store = await readStore();
  const activeBans = store.siteBans.filter(isActiveSiteBan);
  const devices = activeBans.flatMap(ban => {
    const visitors = store.siteVisitors.filter(item =>
      (ban.visitorHash && item.visitorHash === ban.visitorHash) ||
      (ban.ip && item.ip === ban.ip)
    );
    const matchingVisitors = visitors.length ? visitors : [null];
    return matchingVisitors.map(visitor => {
      const attack = store.securityAttacks.find(item =>
        (ban.ip && item.ip === ban.ip) ||
        (ban.visitorHash && item.visitorHash && item.visitorHash === ban.visitorHash)
      ) || null;
      const fingerprint = String(attack?.keyFingerprint || "");
      const matchedKey = fingerprint
        ? store.keys.find(key => sha256(String(key.code || "")).slice(0, 20) === fingerprint)
        : null;
      const deviceName = String(
        attack?.deviceModel ||
        (visitor ? inferDeviceFromUserAgent(visitor.userAgent) : "") ||
        "جهاز غير معروف"
      ).slice(0, 100);
      const platform = String(
        attack?.platform ||
        (visitor ? ((String(visitor.userAgent || "").match(/Android|iPhone|iPad|Windows|Mac OS|Linux/i) || [])[0] || "") : "")
      ).slice(0, 50);
      const reseller = matchedKey ? store.resellers.find(item => item.id === matchedKey.resellerId) : null;
      return {
        banId: ban.id,
        visitorId: visitor?.id || "",
        ip: ban.ip || visitor?.ip || attack?.ip || "",
        deviceName,
        platform,
        userAgent: String(attack?.userAgent || visitor?.userAgent || "").slice(0, 180),
        code: matchedKey ? matchedKey.code : "",
        codeOwner: matchedKey ? (reseller?.label || "الإدارة") : "",
        codeStatus: matchedKey ? (matchedKey.isActive === false ? "STOPPED" : licenseStatus(matchedKey).status) : "",
        reason: ban.reason || "حظر أمني",
        createdAt: ban.createdAt || "",
        bannedAt: ban.createdAt || "",
        expiresAt: ban.expiresAt || null,
        visitorSeenAt: visitor?.lastSeenAt || null,
        attackAt: attack?.at || null
      };
    });
  }).sort((a, b) => Date.parse(b.bannedAt || "") - Date.parse(a.bannedAt || ""));
  res.setHeader("Cache-Control", "no-store");
  res.json({ devices });
});

app.post("/api/admin/site/bans", requireAuth("admin"), securityLimiter, async (req, res) => {
  const ip = String(req.body?.ip || "").trim();
  const reason = String(req.body?.reason || "حظر إداري").replace(/[<>\\u0000-\\u001f]/g, "").trim().slice(0, 200);
  if (!net.isIP(ip)) return res.status(400).json({ error: "أدخل عنوان IPv4 أو IPv6 صحيحاً." });
  const result = await mutateStore(store => {
    const existing = store.siteBans.find(item => isActiveSiteBan(item) && item.ip === ip);
    if (existing) {
      existing.reason = reason || existing.reason;
      return { ban: existing, created: false };
    }
    const ban = {
      id: newId(), ip, reason: reason || "حظر إداري",
      active: true, createdAt: new Date().toISOString(),
      actorId: String(req.auth.sub || "admin")
    };
    store.siteBans.unshift(ban);
    store.siteBans = store.siteBans.slice(0, 5000);
    return { ban, created: true };
  });
  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub,
    eventType: result.created ? "site_ip_banned" : "site_ip_ban_updated",
    targetType: "ip", targetId: sha256(ip).slice(0, 16),
    metadata: { reason: result.ban.reason }
  });
  res.status(result.created ? 201 : 200).json({ ok: true, ...result });
});

app.post("/api/admin/site/visitors/:id/ban", requireAuth("admin"), securityLimiter, async (req, res) => {
  const reason = String(req.body?.reason || "حظر زائر من الموقع").replace(/[<>\\u0000-\\u001f]/g, "").trim().slice(0, 200);
  const visitor = (await readStore()).siteVisitors.find(item => item.id === req.params.id);
  if (!visitor || !net.isIP(String(visitor.ip || ""))) return res.status(404).json({ error: "الزائر غير موجود." });
  const result = await mutateStore(store => {
    const existing = store.siteBans.find(item => isActiveSiteBan(item) &&
      (item.ip === visitor.ip || item.visitorHash === visitor.visitorHash));
    if (existing) {
      existing.ip = visitor.ip;
      existing.visitorHash = visitor.visitorHash;
      existing.reason = reason || existing.reason;
      existing.type = "visitor_and_ip";
      return { ban: existing, created: false };
    }
    const ban = {
      id: newId(), type: "visitor_and_ip", ip: visitor.ip, visitorHash: visitor.visitorHash,
      reason: reason || "حظر زائر من الموقع",
      active: true, createdAt: new Date().toISOString(),
      actorId: String(req.auth.sub || "admin")
    };
    store.siteBans.unshift(ban);
    return { ban, created: true };
  });
  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub, eventType: "site_visitor_banned",
    targetType: "ip", targetId: sha256(visitor.ip).slice(0, 16),
    metadata: { reason: result.ban.reason }
  });
  res.status(result.created ? 201 : 200).json({ ok: true, ...result });
});

app.delete("/api/admin/site/bans/:id", requireAuth("admin"), securityLimiter, async (req, res) => {
  const result = await mutateStore(store => {
    const ban = store.siteBans.find(item => item.id === req.params.id && item.active !== false);
    if (!ban) return null;
    ban.active = false;
    ban.revokedAt = new Date().toISOString();
    ban.revokedBy = String(req.auth.sub || "admin");
    return { ip: ban.ip, reason: ban.reason };
  });
  if (!result) return res.status(404).json({ error: "الحظر غير موجود أو تم رفعه سابقاً." });
  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub, eventType: "site_ip_unbanned",
    targetType: "ip", targetId: sha256(result.ip).slice(0, 16)
  });
  res.json({ ok: true, ip: result.ip, message: "تم رفع حظر عنوان IP." });
});

app.get("/api/admin/overview", requireAuth("admin"), async (_req, res) => {
  const store = await readStore();
  res.json({
    resellers: store.resellers.length,
    keys: store.keys.length,
    activeKeys: store.keys.filter(key => key.isActive !== false && !licenseStatus(key, store.settings.maintenance.client ? store.settings.maintenance.clientStartedAt : null).expired).length,
    balance: Number(store.resellers.reduce((sum, item) => sum + Number(item.balance || 0), 0).toFixed(2))
  });
});

const isStrongAdminPassword = password =>
  typeof password === "string" && password.length >= 14 && password.length <= 128 &&
  /[a-z]/.test(password) && /[A-Z]/.test(password) && /[0-9]/.test(password) &&
  /[^A-Za-z0-9]/.test(password);

app.get("/api/admin/settings", requireAuth("admin"), async (_req, res) => {
  const store = await readStore();
  res.json({ basePrice: store.settings.basePrice, maintenance: store.settings.maintenance,
    adminPasswordChangedAt: store.settings.adminPasswordChangedAt });
});

app.patch("/api/admin/settings", requireAuth("admin"), async (req, res) => {
  const price = Number(req.body?.price);
  if (!Number.isFinite(price) || price < 0 || price > 1000000)
    return res.status(400).json({ error: "السعر يجب أن يكون رقماً صالحاً بين 0 و1000000." });
  await mutateStore(store => { store.settings.basePrice = Number(price.toFixed(2)); });
  res.json({ ok: true, basePrice: Number(price.toFixed(2)) });
});

app.patch("/api/admin/settings/maintenance", requireAuth("admin"), async (req, res) => {
  const { client, reseller } = req.body || {};
  if ((client !== undefined && typeof client !== "boolean") ||
      (reseller !== undefined && typeof reseller !== "boolean") ||
      (client === undefined && reseller === undefined))
    return res.status(400).json({ error: "حالة الصيانة غير صالحة." });
  const maintenance = await mutateStore(store => {
    const now = Date.now();
    const current = store.settings.maintenance;

    // Client maintenance pauses every key that was still active when maintenance began.
    if (client !== undefined) {
      const wasPaused = current.client === true;
      if (client && !wasPaused) {
        current.clientStartedAt = new Date(now).toISOString();
        for (const key of store.keys) {
          const expiry = Date.parse(key.expiresAt || "");
          if (Number.isFinite(expiry) && expiry > now) {
            key.clientMaintenancePausedAt = current.clientStartedAt;
          }
        }
      } else if (!client && wasPaused) {
        const fallbackPauseAt = Date.parse(current.clientStartedAt || "");
        for (const key of store.keys) {
          const expiry = Date.parse(key.expiresAt || "");
          const pauseAt = Date.parse(key.clientMaintenancePausedAt || "");
          const effectivePauseAt = Number.isFinite(pauseAt) ? pauseAt : fallbackPauseAt;
          // Extend only keys that were active when maintenance began.
          if (Number.isFinite(expiry) && Number.isFinite(effectivePauseAt) && expiry > effectivePauseAt && now > effectivePauseAt) {
            key.expiresAt = new Date(expiry + (now - effectivePauseAt)).toISOString();
          }
          delete key.clientMaintenancePausedAt;
        }
        current.clientStartedAt = null;
      }
      current.client = client;
    }
    return current;
  });
  res.json({ ok: true, maintenance });
});

app.get("/api/public/maintenance", publicMaintenanceLimiter, siteIpGate, async (_req, res) => {
  const store = await readStore();
  res.json({ maintenance: store.settings.maintenance });
});

const gatewayLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "وصلت إلى الحد المسموح مؤقتاً. حاول لاحقاً." }
});
const claimStatusLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "طلبات التحقق كثيرة. انتظر قليلاً." }
});

function offerwallReady() {
  return Boolean(
    OFFERWALLME_PUBLIC_API_KEY &&
    OFFERWALLME_PRIVATE_SECRET &&
    OFFERWALLME_BEARER_TOKEN &&
    /^[A-Z]{2}$/.test(OFFERWALLME_DEFAULT_COUNTRY)
  );
}

app.get("/api/public/gateway-config", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({
    ready: offerwallReady(),
    durationMs: 3600000,
    durationLabel: "ساعة واحدة",
    startsOnFirstUse: true,
    provider: "Offerwall.me"
  });
});

function safeIpAddress(req) {
  let value = String(req.ip || "").trim();
  if (value.startsWith("::ffff:")) value = value.slice(7);
  return net.isIP(value) ? value : "";
}

function visitorCountry(_req) {
  // Use the publisher-configured audience country unless the app is placed behind
  // a trusted country-aware proxy. This Railway service is also directly reachable,
  // so do not trust a client-supplied country header.
  return OFFERWALLME_DEFAULT_COUNTRY;
}

function signedOfferwallIdentity(userId, expiresAt) {
  const message = [
    "offerwall-user-v1",
    OFFERWALLME_PUBLIC_API_KEY,
    userId,
    String(expiresAt)
  ].join("\n");
  return crypto.createHmac("sha256", OFFERWALLME_PRIVATE_SECRET).update(message, "utf8").digest("hex");
}

function equalHexDigest(expected, supplied) {
  const a = Buffer.from(String(expected || "").toLowerCase(), "hex");
  const b = Buffer.from(String(supplied || "").toLowerCase(), "hex");
  return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function getOfferwallShortlinks(userId, ip, country, identityExpires, identitySignature) {
  const endpoint = new URL("https://offerwall.me/slapi.php");
  endpoint.searchParams.set("api", OFFERWALLME_PUBLIC_API_KEY);
  endpoint.searchParams.set("token", OFFERWALLME_BEARER_TOKEN);
  endpoint.searchParams.set("id", userId);
  endpoint.searchParams.set("ip", ip);
  endpoint.searchParams.set("country", country);
  endpoint.searchParams.set("identityExpires", String(identityExpires));
  endpoint.searchParams.set("identitySignature", identitySignature);

  const response = await fetch(endpoint, {
    method: "GET",
    headers: { "Accept": "application/json" },
    signal: AbortSignal.timeout(15000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || Number(data.status) !== 200 || !Array.isArray(data.data)) {
    const message = String(data.message || data.error || "لم تُرجع منصة المكافآت روابط متاحة لهذا البلد.");
    throw new Error(message.slice(0, 220));
  }

  const available = data.data.filter(item => {
    if (!item || typeof item.url !== "string") return false;
    const remaining = item.remaining_views == null ? 1 : Number(item.remaining_views);
    const daily = item.daily_limit == null ? 1 : Number(item.daily_limit);
    if (!(remaining > 0) || !(daily > 0)) return false;
    const countries = Array.isArray(item.countries) ? item.countries.map(v => String(v).toUpperCase()) : ["ALL"];
    return countries.includes("ALL") || countries.includes(country);
  });
  if (!available.length) throw new Error("لا توجد روابط مختصرة متاحة حالياً لبلدك. جرّب لاحقاً.");
  return available;
}

function validateOfferwallStartUrl(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || !(url.hostname === "offerwall.me" || url.hostname.endsWith(".offerwall.me"))) return null;
    return url.toString();
  } catch {
    return null;
  }
}

app.post("/api/public/claim/start", gatewayLimiter, async (req, res) => {
  if (!offerwallReady()) {
    return res.status(503).json({ error: "إعدادات Offerwall.me لم تكتمل على السيرفر بعد." });
  }

  const storeBefore = await readStore();
  if (storeBefore.settings.maintenance.client) {
    return res.status(503).json({ error: "إصدار المفاتيح متوقف مؤقتاً للصيانة." });
  }

  const ip = safeIpAddress(req);
  if (!ip) return res.status(400).json({ error: "تعذر تحديد عنوان اتصالك. أعد تحميل الصفحة وحاول مجدداً." });
  const country = visitorCountry(req);

  try {
    const userId = newId();
    const sessionToken = crypto.randomBytes(32).toString("base64url");
    const now = Date.now();
    const identityExpires = Math.floor(now / 1000) + (4 * 60 * 60);
    const identitySignature = signedOfferwallIdentity(userId, identityExpires);

    const shortlinks = await getOfferwallShortlinks(
      userId, ip, country, identityExpires, identitySignature
    );
    const selected = shortlinks[crypto.randomInt(shortlinks.length)];
    const shortlinkUrl = validateOfferwallStartUrl(selected.url);
    if (!shortlinkUrl) throw new Error("أعادت منصة المكافآت رابطاً غير صالح. لم يتم إنشاء مفتاح.");

    const claim = {
      id: newId(),
      userId,
      sessionTokenHash: sha256(sessionToken),
      country,
      ipHash: sha256(ip),
      campaignId: String(selected.id || "").slice(0, 120),
      campaignName: String(selected.name || selected.shortlink || "رابط مختصر").slice(0, 120),
      reward: Number.isFinite(Number(selected.reward)) ? Number(selected.reward) : null,
      state: "pending",
      keyId: null,
      transactionId: null,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 24 * 60 * 60 * 1000).toISOString()
    };

    const saved = await mutateStore(store => {
      if (store.settings.maintenance.client) return false;
      store.claimSessions.push(claim);
      const cutoff = now - (7 * 24 * 60 * 60 * 1000);
      store.claimSessions = store.claimSessions.filter(item => Date.parse(item.createdAt || 0) > cutoff);
      store.offerwallTransactions = store.offerwallTransactions.slice(-5000);
      return true;
    });
    if (!saved) return res.status(503).json({ error: "تم تفعيل الصيانة قبل بدء المهمة. لم يتم إنشاء جلسة." });

    return res.status(201).json({
      ok: true,
      sessionToken,
      shortlinkUrl,
      campaignName: claim.campaignName,
      reward: claim.reward,
      country,
      expiresAt: claim.expiresAt
    });
  } catch (error) {
    console.error("Offerwall.me shortlink session failed:", error.message);
    return res.status(502).json({
      error: error.message || "تعذر الحصول على رابط مختصر من منصة المكافآت. حاول لاحقاً."
    });
  }
});

app.post("/api/public/claim/status", claimStatusLimiter, async (req, res) => {
  const token = String(req.body?.sessionToken || "").trim();
  if (!/^[A-Za-z0-9_-]{40,60}$/.test(token)) {
    return res.status(400).json({ error: "جلسة المطالبة غير صالحة." });
  }
  const hash = sha256(token);
  const store = await readStore();
  const claim = store.claimSessions.find(item =>
    item.sessionTokenHash === hash && Date.parse(item.expiresAt || "") > Date.now()
  );
  if (!claim) return res.status(404).json({ state: "expired", error: "انتهت جلسة الحصول على المفتاح. ابدأ من جديد." });
  if (claim.state !== "completed" || !claim.keyId) {
    return res.json({ state: claim.state || "pending", completed: false });
  }
  const key = store.keys.find(item => item.id === claim.keyId);
  if (!key || key.isActive === false) {
    return res.json({ state: "reversed", completed: false, error: "تم عكس عملية المكافأة أو إلغاء المفتاح من المنصة." });
  }
  return res.json({
    state: "completed",
    completed: true,
    key: key.code,
    durationMs: key.durationMs,
    durationLabel: key.durationLabel,
    startsOnFirstUse: true
  });
});

app.post("/api/public/offerwallme/postback", async (req, res) => {
  if (!OFFERWALLME_PRIVATE_SECRET) return res.status(503).type("text/plain").send("not configured");

  // Offerwall.me sends publisher postbacks as HTTP POST. Accept both
  // form-encoded/JSON bodies and query parameters for compatibility with
  // placement-level URL templates, without trusting any client-supplied state.
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const params = { ...req.query, ...body };
  const pick = (...names) => {
    for (const name of names) {
      const value = params[name];
      if (value !== undefined && value !== null && String(value).trim() !== "") return String(value).trim();
    }
    return "";
  };
  const subId = pick("subId", "subid");
  const transId = pick("transId", "transid");
  const reward = pick("reward");
  const status = pick("status");
  const offerType = pick("offer_type", "offerType").toLowerCase();
  const signature = pick("signature").toLowerCase();

  if (!subId || !transId || !reward || !signature || !/^[12]$/.test(status)) {
    return res.status(400).type("text/plain").send("missing parameters");
  }

  const expected = crypto.createHash("md5")
    .update(subId + transId + reward + OFFERWALLME_PRIVATE_SECRET, "utf8")
    .digest("hex");
  if (!equalHexDigest(expected, signature)) {
    return res.status(403).type("text/plain").send("invalid signature");
  }

  try {
    await mutateStore(store => {
      const existingTx = store.offerwallTransactions.find(item => item.transId === transId);
      const claim = store.claimSessions.find(item => item.userId === subId);
      if (!claim) {
        if (!existingTx) store.offerwallTransactions.push({
          transId, userId: subId, reward, status, offerType,
          accepted: false, reason: "unknown_user", createdAt: new Date().toISOString()
        });
        return;
      }

      if (status === "2") {
        // A reversal may revoke only the key created for this exact transaction.
        // Never disable a different key merely because the subId matches.
        if (existingTx) {
          existingTx.status = "2";
          existingTx.reversedAt = new Date().toISOString();
          if (existingTx.accepted && existingTx.keyId) {
            const reversedKey = store.keys.find(item => item.id === existingTx.keyId);
            if (reversedKey) reversedKey.isActive = false;
            const matchingClaim = store.claimSessions.find(item =>
              item.userId === subId && item.transactionId === transId
            );
            if (matchingClaim) matchingClaim.state = "reversed";
          }
        } else {
          store.offerwallTransactions.push({
            transId, userId: subId, reward, status, offerType,
            accepted: false, reason: "reversal_before_credit",
            createdAt: new Date().toISOString()
          });
          claim.state = "reversed";
        }
        return;
      }

      if (existingTx || claim.keyId || offerType !== "shortlink" ||
          Date.parse(claim.expiresAt || "") <= Date.now() ||
          claim.state === "reversed" ||
          store.settings.maintenance.client) {
        if (!existingTx) store.offerwallTransactions.push({
          transId, userId: subId, reward, status, offerType,
          accepted: false,
          reason: offerType !== "shortlink" ? "not_shortlink" : "duplicate_or_expired",
          createdAt: new Date().toISOString()
        });
        return;
      }

      const now = new Date().toISOString();
      const key = {
        id: newId(),
        code: newLicenseCode(),
        resellerId: null,
        durationMs: 3600000,
        durationLabel: "ساعة واحدة",
        devices: 1,
        isActive: true,
        createdAt: now,
        expiresAt: null,
        source: "OFFERWALLME_SHORTLINK",
        offerwallTransactionId: transId
      };
      store.keys.push(key);
      claim.state = "completed";
      claim.keyId = key.id;
      claim.transactionId = transId;
      claim.completedAt = now;
      store.offerwallTransactions.push({
        transId, userId: subId, reward, status, offerType,
        accepted: true, keyId: key.id, createdAt: now
      });
    });

    return res.status(200).type("text/plain").send("ok");
  } catch (error) {
    console.error("Offerwall.me postback processing failed:", error.message);
    return res.status(500).type("text/plain").send("processing failed");
  }
});

app.post("/api/admin/settings/password", requireAuth("admin"), async (req, res) => {
  const currentPassword = String(req.body?.currentPassword || "");
  const newPassword = String(req.body?.newPassword || "");
  if (!isStrongAdminPassword(newPassword))
    return res.status(400).json({ error: "كلمة المرور الجديدة تحتاج 14 حرفاً على الأقل، وأحرفاً كبيرة وصغيرة ورقماً ورمزاً." });
  if (currentPassword === newPassword)
    return res.status(400).json({ error: "اختر كلمة مرور مختلفة عن الحالية." });
  const newHash = await bcrypt.hash(newPassword, 12);
  const result = await mutateStore(async store => {
    const currentHash = store.settings.adminPasswordHash || await ADMIN_PASSWORD_HASH;
    if (!await bcrypt.compare(currentPassword, currentHash)) return { error: "كلمة المرور الحالية غير صحيحة." };
    store.settings.adminPasswordHash = newHash;
    store.settings.adminSessionVersion = Number(store.settings.adminSessionVersion || 0) + 1;
    store.settings.adminPasswordChangedAt = new Date().toISOString();
    return { lastChangedAt: store.settings.adminPasswordChangedAt };
  });
  if (result.error) return res.status(401).json({ error: result.error });
  res.json({ ok: true, lastChangedAt: result.lastChangedAt, message: "تم تغيير كلمة المرور وإبطال الجلسات السابقة." });
});

app.get("/api/admin/resellers", requireAuth("admin"), async (_req, res) => {
  const store = await readStore();
  res.json({ resellers: store.resellers.map(item => publicReseller(store, item)) });
});

app.post("/api/admin/resellers", requireAuth("admin"), async (req, res) => {
  const label = cleanLabel(req.body?.label || req.body?.code);
  const balance = Number(req.body?.balance ?? 0);
  if (!label) return res.status(400).json({ error: "أدخل اسم الموزع." });
  if (!Number.isFinite(balance) || balance < 0 || balance > 1000000) return res.status(400).json({ error: "قيمة الرصيد غير صالحة." });
  const requestedCode = String(req.body?.code || "").trim();
  const code = requestedCode || newCode("HAX-R");
  if (code.length < 8 || code.length > 80 || !/^[A-Za-z0-9_-]+$/.test(code)) {
    return res.status(400).json({ error: "رمز الموزع يجب أن يكون من 8 إلى 80 حرفاً أو رقماً." });
  }
  const codeHash = sha256(code.toUpperCase());
  const reseller = {
    id: newId(), label: label || code, codeHash,
    displayCode: code.length > 12 ? code.slice(0, 8) + "••••" : code,
    balance: Number(balance.toFixed(2)),
    createdAt: new Date().toISOString()
  };
  const duplicate = (await readStore()).resellers.some(item => item.codeHash === codeHash);
  if (duplicate) return res.status(409).json({ error: "رمز الموزع مستخدم مسبقاً." });
  await mutateStore(store => { store.resellers.push(reseller); });
  res.status(201).json({ reseller: { id: reseller.id, label: reseller.label, displayCode: reseller.displayCode, balance: reseller.balance }, accessCode: code });
});

app.patch("/api/admin/resellers/:id/balance", requireAuth("admin"), async (req, res) => {
  const amount = Number(req.body?.amount);
  const action = req.body?.action;
  if (!Number.isFinite(amount) || amount <= 0 || amount > 1000000 || !["add", "deduct"].includes(action)) {
    return res.status(400).json({ error: "تحقق من المبلغ ونوع العملية." });
  }
  const updated = await mutateStore(store => {
    const reseller = store.resellers.find(item => item.id === req.params.id);
    if (!reseller) return null;
    const next = Number((reseller.balance + (action === "add" ? amount : -amount)).toFixed(2));
    if (next < 0) return { insufficient: true };
    reseller.balance = next;
    return publicReseller(store, reseller);
  });
  if (!updated) return res.status(404).json({ error: "الموزع غير موجود." });
  if (updated.insufficient) return res.status(409).json({ error: "الرصيد لا يسمح بهذه العملية." });
  res.json({ reseller: updated });
});

app.delete("/api/admin/resellers/:id", requireAuth("admin"), async (req, res) => {
  const removed = await mutateStore(store => {
    const before = store.resellers.length;
    store.resellers = store.resellers.filter(item => item.id !== req.params.id);
    const removedIds = new Set(store.keys.filter(key => key.resellerId === req.params.id).map(key => key.id));
    store.keys = store.keys.filter(key => key.resellerId !== req.params.id);
    store.activations = store.activations.filter(item => !removedIds.has(item.keyId));
    return store.resellers.length !== before;
  });
  if (!removed) return res.status(404).json({ error: "الموزع غير موجود." });
  res.json({ ok: true });
});

// HAPP REDLINE access keys: administrator-only and isolated from ordinary HAX/reseller keys.
app.get("/api/admin/happ-site/keys", requireAuth("admin"), securityLimiter, async (_req, res) => {
  const store = await readStore();
  const keys = store.happSiteKeys.slice()
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
    .map(key => ({
      id: key.id,
      codePreview: "HAX-****-" + String(key.codeSuffix || "----"),
      codeSuffix: String(key.codeSuffix || "----"),
      durationMs: key.durationMs,
      durationLabel: key.durationLabel,
      createdAt: key.createdAt,
      firstActivatedAt: key.firstActivatedAt || null,
      expiresAt: key.expiresAt || null,
      lastSeenAt: key.lastSeenAt || null,
      isActive: key.isActive !== false,
      started: Boolean(key.firstActivatedAt),
      status: key.isActive === false ? "STOPPED" :
        (!key.expiresAt ? "NOT_STARTED" : (Date.parse(key.expiresAt) <= Date.now() ? "EXPIRED" : "ACTIVE"))
    }));
  res.setHeader("Cache-Control", "no-store");
  res.json({ keys });
});

app.post("/api/admin/happ-site/keys", requireAuth("admin"), securityLimiter, async (req, res) => {
  const durationMs = Number(req.body?.durationMs);
  const durationInfo = getDurationInfo(durationMs);
  const quantity = Number(req.body?.quantity);
  if (!durationInfo) return res.status(400).json({ error: "المدة يجب أن تكون من ثانية واحدة إلى 365 يوماً." });
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 50) {
    return res.status(400).json({ error: "الكمية يجب أن تكون بين 1 و50." });
  }

  const created = await mutateStore(store => {
    const existingHashes = new Set(store.happSiteKeys.map(item => item.codeHash));
    const keys = [];
    for (let i = 0; i < quantity; i++) {
      let code = "", codeHash = "";
      do {
        code = newHappSiteCode();
        codeHash = happSiteCodeHash(code);
      } while (existingHashes.has(codeHash));
      existingHashes.add(codeHash);
      const key = {
        id: newId(),
        codeHash,
        codeSuffix: code.slice(-4),
        durationMs: durationInfo.durationMs,
        durationLabel: durationInfo.label,
        isActive: true,
        createdAt: new Date().toISOString(),
        createdBy: String(req.auth.sub || "admin"),
        firstActivatedAt: null,
        expiresAt: null,
        deviceHash: null,
        lastSeenAt: null
      };
      store.happSiteKeys.push(key);
      keys.push({ id: key.id, code, durationLabel: key.durationLabel, createdAt: key.createdAt });
    }
    return keys;
  });

  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub,
    eventType: "happ_site_keys_created", targetType: "happ_site",
    metadata: { quantity: created.length, durationMs }
  });
  res.status(201).json({ keys: created });
});

app.patch("/api/admin/happ-site/keys/:id", requireAuth("admin"), securityLimiter, async (req, res) => {
  if (typeof req.body?.isActive !== "boolean") {
    return res.status(400).json({ error: "حالة المفتاح غير صالحة." });
  }
  const updated = await mutateStore(store => {
    const key = store.happSiteKeys.find(item => item.id === req.params.id);
    if (!key) return null;
    if (req.body.isActive === true && key.expiresAt && Date.parse(key.expiresAt) <= Date.now()) {
      return { expired: true };
    }
    key.isActive = req.body.isActive;
    key.updatedAt = new Date().toISOString();
    return { id: key.id, isActive: key.isActive, codeSuffix: key.codeSuffix };
  });
  if (!updated) return res.status(404).json({ error: "مفتاح موقع HAPP غير موجود." });
  if (updated.expired) return res.status(409).json({ error: "انتهت صلاحية المفتاح ولا يمكن إعادة تفعيله." });
  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub,
    eventType: updated.isActive ? "happ_site_key_enabled" : "happ_site_key_disabled",
    targetType: "happ_site_key", targetId: req.params.id,
    metadata: { keySuffix: updated.codeSuffix }
  });
  res.json({ ok: true, key: updated });
});

app.delete("/api/admin/happ-site/keys/:id", requireAuth("admin"), securityLimiter, async (req, res) => {
  const deleted = await mutateStore(store => {
    const index = store.happSiteKeys.findIndex(item => item.id === req.params.id);
    if (index < 0) return null;
    const [key] = store.happSiteKeys.splice(index, 1);
    return { codeSuffix: key.codeSuffix };
  });
  if (!deleted) return res.status(404).json({ error: "مفتاح موقع HAPP غير موجود." });
  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub,
    eventType: "happ_site_key_deleted", targetType: "happ_site_key", targetId: req.params.id,
    metadata: { keySuffix: deleted.codeSuffix }
  });
  res.json({ ok: true });
});

app.get("/api/admin/keys", requireAuth("admin"), async (_req, res) => {
  const store = await readStore();
  const keys = store.keys.slice().sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt))).map(key => {
    const reseller = store.resellers.find(item => item.id === key.resellerId);
    const activations = store.activations.filter(item => item.keyId === key.id);
    const usedDevices = activations.length;
    return { ...key, ...licenseStatus(key, store.settings.maintenance.client ? store.settings.maintenance.clientStartedAt : null), resellerLabel: reseller ? reseller.label : "الإدارة", usedDevices, activations: activations.map(item => ({ model: item.deviceModel || "الموديل غير متاح", platform: item.devicePlatform || "", activatedAt: item.activatedAt })), isActive: key.isActive !== false };
  });
  res.json({ keys });
});

app.post("/api/admin/keys", requireAuth("admin"), async (req, res) => {
  const durationMs = Number(req.body?.durationMs);
  const durationInfo = getDurationInfo(durationMs);
  const quantity = Number(req.body?.quantity);
  const devices = 1; // HAX keys are always locked to one registered device.
  if (!durationInfo) return res.status(400).json({ error: "المدة يجب أن تكون من ثانية واحدة إلى 365 يوماً." });
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 50) return res.status(400).json({ error: "الكمية يجب أن تكون بين 1 و50." });
  const created = await mutateStore(store => {
    const now = Date.now();
    const keys = Array.from({ length: quantity }, () => {
      const key = {
        id: newId(), code: newLicenseCode(), resellerId: null,
        durationMs: durationInfo.durationMs, durationLabel: durationInfo.label,
        devices, isActive: true, createdAt: new Date(now).toISOString(),
        expiresAt: null
      };
      store.keys.push(key);
      return key;
    });
    return keys;
  });
  res.status(201).json({ keys: created });
});

app.patch("/api/admin/keys/:id", requireAuth("admin"), async (req, res) => {
  const { isActive, expiresAt, devices } = req.body || {};
  if (isActive !== undefined && typeof isActive !== "boolean") return res.status(400).json({ error: "حالة المفتاح غير صالحة." });
  if (devices !== undefined && Number(devices) !== 1) return res.status(400).json({ error: "مفاتيح HAX تسمح بجهاز واحد فقط." });
  if (expiresAt !== undefined && !Number.isFinite(Date.parse(expiresAt))) return res.status(400).json({ error: "تاريخ الانتهاء غير صالح." });
  const updated = await mutateStore(store => {
    const key = store.keys.find(item => item.id === req.params.id);
    if (!key) return null;
    if (devices !== undefined) key.devices = 1;
    if (isActive !== undefined) {
      key.isActive = isActive;
      if (isActive === true) {
        delete key.accessMessageBlocked;
        delete key.accessMessage;
        delete key.accessMessageSetAt;
        delete key.accessMessageSetBy;
        if (key.banReason === "security_admin_ban") {
          delete key.banReason;
          delete key.bannedAt;
          delete key.securityBanReason;
        }
      }
    }
    if (expiresAt !== undefined) key.expiresAt = new Date(expiresAt).toISOString();
    return key;
  });
  if (!updated) return res.status(404).json({ error: "المفتاح غير موجود." });
  if (updated.conflict) return res.status(409).json({ error: "عدد الأجهزة أقل من عدد الأجهزة المستخدمة حالياً." });
  res.json({ key: updated });
});

app.post("/api/admin/keys/:id/expired-message", requireAuth("admin"), securityLimiter, async (req, res) => {
  const result = await mutateStore(store => {
    const key = store.keys.find(item => item.id === req.params.id);
    if (!key) return null;
    return applyKeyExpiredMessage(key, req.auth.sub);
  });
  if (!result) return res.status(404).json({ error: "المفتاح غير موجود." });
  if (result.error) return res.status(409).json({ error: result.error });
  await recordSecurityEvent({
    actorRole: "admin", actorId: req.auth.sub,
    eventType: "key_expiry_message_set", targetType: "key", targetId: req.params.id,
    metadata: { keySuffix: String(result.key.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4), reason: "custom_expired_message" }
  });
  res.json({
    ok: true, key: result.key, isActive: result.key.isActive !== false,
    message: "تم إظهار رسالة انتهاء الصلاحية لهذا المفتاح دون تعطيله."
  });
});

app.post("/api/admin/keys/:id/reset", requireAuth("admin"), async (req, res) => {
  const result = await mutateStore(store => {
    const key = store.keys.find(item => item.id === req.params.id);
    if (!key) return null;
    const before = store.activations.length;
    store.activations = store.activations.filter(item => item.keyId !== req.params.id);
    key.devices = 1;
    // Reset revokes every previously issued subscription URL. Clear only the
    // distribution lock; preserve an independent manual admin disable state.
    if (key.banReason === "subscription_distribution") {
      key.isActive = true;
      delete key.banReason;
      delete key.bannedAt;
      delete key.distributionAttempt;
    }
    // A reset creates a fresh activation with a fresh Happ HWID binding.

    return before - store.activations.length;
  });
  if (result === null) return res.status(404).json({ error: "المفتاح غير موجود." });
  res.json({ ok: true, resetDevices: result });
});

app.delete("/api/admin/keys/:id", requireAuth("admin"), async (req, res) => {
  const deleted = await mutateStore(store => {
    const before = store.keys.length;
    store.keys = store.keys.filter(item => item.id !== req.params.id);
    store.activations = store.activations.filter(item => item.keyId !== req.params.id);
    return store.keys.length !== before;
  });
  if (!deleted) return res.status(404).json({ error: "المفتاح غير موجود." });
  res.json({ ok: true });
});

app.delete("/api/admin/keys", requireAuth("admin"), async (_req, res) => {
  const count = await mutateStore(store => {
    const previous = store.keys.length;
    store.keys = [];
    store.activations = [];
    return previous;
  });
  res.json({ ok: true, deleted: count });
});

app.get("/api/reseller/me", requireAuth("reseller"), async (req, res) => {
  const store = await readStore();
  const current = store.resellers.find(item => item.id === req.reseller.id);
  if (!current) return res.status(404).json({ error: "الحساب غير موجود." });
  res.json(publicReseller(store, current));
});

app.get("/api/reseller/keys", requireAuth("reseller"), async (req, res) => {
  const store = await readStore();
  const keys = store.keys.filter(key => key.resellerId === req.reseller.id).sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map(key => {
    const activations = store.activations.filter(item => item.keyId === key.id);
    return { ...key, ...licenseStatus(key, store.settings.maintenance.client ? store.settings.maintenance.clientStartedAt : null), usedDevices: activations.length, activations: activations.map(item => ({ model: item.deviceModel || "الموديل غير متاح", platform: item.devicePlatform || "", activatedAt: item.activatedAt })), isActive: key.isActive !== false };
  });
  res.json({ keys });
});

app.post("/api/reseller/keys", requireAuth("reseller"), async (req, res) => {
  const durationMs = Number(req.body?.durationMs);
  const durationInfo = getDurationInfo(durationMs);
  const quantity = Number(req.body?.quantity);
  const devices = 1; // Reseller-created keys are also single-device.
  if (!durationInfo) return res.status(400).json({ error: "المدة يجب أن تكون من ثانية واحدة إلى 365 يوماً." });
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10) return res.status(400).json({ error: "الكمية يجب أن تكون بين 1 و10." });
  const result = await mutateStore(store => {
    const reseller = store.resellers.find(item => item.id === req.reseller.id);
    if (!reseller) return { error: "الحساب غير موجود.", status: 404 };
    const unitPrice = Number(store.settings.basePrice ?? 1);
    const total = Number((unitPrice * quantity).toFixed(2));
    if (reseller.balance < total) return { error: "رصيدك غير كافٍ لإنشاء هذه المفاتيح.", status: 409 };
    const now = Date.now();
    const created = Array.from({ length: quantity }, () => {
      const key = {
        id: newId(), code: newLicenseCode(),
        resellerId: reseller.id,
        durationMs: durationInfo.durationMs,
        durationLabel: durationInfo.label,
        devices, isActive: true,
        createdAt: new Date(now).toISOString(),
        expiresAt: null
      };
      store.keys.push(key);
      return key;
    });
    reseller.balance = Number((reseller.balance - total).toFixed(2));
    return { keys: created, total, balance: reseller.balance };
  });
  if (result.error) return res.status(result.status).json({ error: result.error });
  res.status(201).json(result);
});

app.delete("/api/reseller/keys/:id", requireAuth("reseller"), async (req, res) => {
  const deleted = await mutateStore(store => {
    const index = store.keys.findIndex(key => key.id === req.params.id && key.resellerId === req.reseller.id);
    if (index < 0) return false;
    const [removed] = store.keys.splice(index, 1);
    store.activations = store.activations.filter(item => item.keyId !== removed.id);
    return true;
  });
  if (!deleted) return res.status(404).json({ error: "المفتاح غير موجود." });
  res.json({ ok: true });
});

app.delete("/api/reseller/keys", requireAuth("reseller"), async (req, res) => {
  const count = await mutateStore(store => {
    const before = store.keys.length;
    const removedIds = new Set(store.keys.filter(key => key.resellerId === req.reseller.id).map(key => key.id));
    store.keys = store.keys.filter(key => key.resellerId !== req.reseller.id);
    store.activations = store.activations.filter(item => !removedIds.has(item.keyId));
    return before - store.keys.length;
  });
  res.json({ ok: true, deleted: count });
});

const verifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { valid: false, reason: "too_many_requests" }
});

const happSiteVerifyLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  keyGenerator: clientRateLimitKey,
  message: { valid: false, reason: "too_many_requests" }
});

app.post("/api/check", verifyLimiter, siteIpGate, async (req, res) => {
  const code = normalizeLicenseCode(req.body?.code);
  if (!isSupportedLicenseCode(code)) return res.json({ valid: false, reason: "invalid_format" });
  const store = await readStore();
  if (isRequestSiteBanned(store, req)) {
    return res.json({ valid: false, reason: "user_banned", message: SITE_BANNED_ACCESS_MESSAGE });
  }
  if (store.settings.maintenance.client) return res.json({ valid: false, reason: "maintenance" });
  const key = store.keys.find(item => normalizeLicenseCode(item.code) === code);
  if (!key) return res.json({ valid: false, reason: "code_not_found" });
  const existingActivation = store.activations.find(item => item.keyId === key.id);
  if (isActivationSiteBanned(store, existingActivation)) {
    return res.json({ valid: false, reason: "user_banned", message: SITE_BANNED_ACCESS_MESSAGE });
  }
  if (key.banReason === "subscription_distribution") return res.json({ valid: false, reason: "subscription_distribution_banned" });
  if (key.accessMessageBlocked === true) return res.json({
    valid: false, reason: "custom_access_message",
    message: key.accessMessage || KEY_EXPIRED_CUSTOM_MESSAGE
  });
  if (key.isActive === false) return res.json({ valid: false, reason: "code_disabled" });
  if (key.expiresAt && new Date(key.expiresAt).getTime() <= Date.now()) return res.json({ valid: false, reason: "code_expired" });
  return res.json({ valid: true, expires_at: key.expiresAt || null, started: Boolean(key.expiresAt), created_at: key.createdAt, max_devices: key.devices });
});

function inferDeviceFromUserAgent(userAgent) {
  const ua = String(userAgent || "");
  let browser = "متصفح غير معروف";
  if (/EdgA?\//i.test(ua)) browser = "Edge";
  else if (/SamsungBrowser\//i.test(ua)) browser = "Samsung Internet";
  else if (/OPR\//i.test(ua)) browser = "Opera";
  else if (/Firefox\//i.test(ua) || /FxiOS\//i.test(ua)) browser = "Firefox";
  else if (/CriOS\//i.test(ua) || /Chrome\//i.test(ua)) browser = "Chrome";
  else if (/Safari\//i.test(ua)) browser = "Safari";

  const android = ua.match(/Android[^;)]*;\s*([^;)]+)/i);
  if (android) {
    const candidate = android[1].replace(/\s+Build\/.*/i, "").trim();
    if (candidate && !/^(?:k|wv|mobile|linux|armv\d+|unknown)$/i.test(candidate)) return candidate.slice(0, 80);
    return ("Android phone · " + browser).slice(0, 80);
  }
  if (/iPhone/i.test(ua)) return "iPhone · " + browser;
  if (/iPad/i.test(ua)) return "iPad · " + browser;
  if (/Windows NT/i.test(ua)) return "Windows PC · " + browser;
  if (/Macintosh|Mac OS X/i.test(ua)) return "Mac · " + browser;
  if (/CrOS/i.test(ua)) return "Chromebook · " + browser;
  if (/Linux/i.test(ua)) return "Linux device · " + browser;
  return ("جهاز غير محدد · " + browser).slice(0, 80);
}

app.get("/api/private/subscription-config/:filename", async (req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
  res.setHeader("Pragma", "no-cache");
  if (!suppliedSubscriptionSecretMatches(req.get("x-hax-subscription-secret"))) {
    return res.status(404).type("text/plain").send("Not found");
  }
  const filename = String(req.params.filename || "");
  if (!SUPPORTED_SUBSCRIPTION_FILES.has(filename)) return res.status(404).type("text/plain").send("Not found");
  try {
    const file = filename === "7WAY.json" ? await getGithubSubscriptionConfig() : await getGithubSubscriptionFile(filename);
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Content-Length", String(file.content.length));
    return res.status(200).send(file.content);
  } catch (error) {
    console.error("[PRIVATE_SUBSCRIPTION_CONFIG]", error.code || error.message);
    return res.status(503).type("text/plain").send("Subscription configuration unavailable");
  }
});

app.get("/api/private/subscription/:token", async (req, res) => {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
  res.setHeader("Pragma", "no-cache");
  if (!suppliedSubscriptionSecretMatches(req.get("x-hax-subscription-secret"))) {
    return res.status(404).type("text/plain").send("Not found");
  }
  const token = String(req.params.token || "");
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return res.status(404).type("text/plain").send("Not found");

  // The public Railway proxy hashes Happ's x-hwid header before forwarding it.
  // Only the hash is stored; raw device identifiers are never persisted or logged.
  const happHwidHash = String(req.get("x-hax-hwid-hash") || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(happHwidHash)) {
    return res.status(428).json({ ok: false, reason: "happ_hwid_required" });
  }

  const decision = await mutateStore(store => {
    const activation = store.activations.find(item => item.subscriptionTokenHash === sha256(token));
    if (!activation) return { status: "not_found" };
    const key = store.keys.find(item => item.id === activation.keyId);
    if (!key) return { status: "not_found" };

    // Happ refresh requests arrive through the private proxy. Trust the client IP
    // only on this secret-authenticated endpoint, then apply active site IP bans.
    const subscriptionClientIp = String(req.get("x-hax-client-ip") || "").trim();
    const activationIp = String(activation.lastIp || "").trim();
    const activationVisitorHash = String(activation.visitorHash || "");
    if (
      isSiteBanMatch(store, subscriptionClientIp, activationVisitorHash) ||
      isSiteBanMatch(store, activationIp, activationVisitorHash)
    ) {
      return { status: "user_banned", banType: "site_ip_or_device" };
    }

    if (key.accessMessageBlocked === true) {
      return {
        status: "custom_access_message",
        message: key.accessMessage || KEY_EXPIRED_CUSTOM_MESSAGE
      };
    }
    if (key.banReason === "subscription_distribution" || key.isActive === false) {
      return { status: "user_banned", banType: "key" };
    }
    if (!key.expiresAt || Date.parse(key.expiresAt) <= Date.now()) {
      return { status: "expired" };
    }
    if (store.settings.maintenance.client) return { status: "maintenance" };

    // Bind the encrypted URL to Happ's stable per-installation HWID.
    // A later refresh from a different HWID proves that the link was copied
    // to another Happ installation: revoke the key and every URL immediately.
    let didBindHwid = false;
    const keySuffix = String(key.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4).toUpperCase();
    if (!activation.subscriptionHwidHash) {
      activation.subscriptionHwidHash = happHwidHash;
      activation.subscriptionHwidBoundAt = new Date().toISOString();
      didBindHwid = true;
    } else if (activation.subscriptionHwidHash !== happHwidHash) {
      key.isActive = false;
      key.banReason = "subscription_distribution";
      key.bannedAt = new Date().toISOString();
      key.distributionAttempt = {
        source: "happ_hwid_mismatch",
        attemptedAt: key.bannedAt
      };
      return { status: "distribution_banned", auditEvent: "happ_hwid_mismatch", keyId: key.id, keySuffix };
    }

    activation.lastHappSeenAt = new Date().toISOString();
    const filename = SUPPORTED_SUBSCRIPTION_FILES.has(key.subscriptionFile)
      ? key.subscriptionFile
      : (SUPPORTED_SUBSCRIPTION_FILES.has(SUBSCRIPTION_CONFIG_FILE) ? SUBSCRIPTION_CONFIG_FILE : "7WAY.json");
    return {
      status: "active", filename, expires_at: key.expiresAt, key_suffix: keySuffix,
      auditEvent: didBindHwid ? "happ_hwid_bound" : null, keyId: key.id, keySuffix
    };
  });

  if (decision.auditEvent) {
    await recordSecurityEvent({
      actorRole: "client", eventType: decision.auditEvent, targetType: "key",
      targetId: decision.keyId, metadata: { keySuffix: decision.keySuffix },
      notify: true
    });
  }

  if (decision.status === "not_found") return res.status(404).json({ ok: false, not_found: true });
  if (decision.status === "custom_access_message") {
    return res.status(423).json({
      ok: false, banned: true, reason: "custom_access_message",
      message: decision.message || KEY_EXPIRED_CUSTOM_MESSAGE
    });
  }
  if (decision.status === "user_banned") {
    return res.status(423).json({
      ok: false, banned: true, reason: "user_banned",
      ban_type: decision.banType || "key"
    });
  }
  if (decision.status === "distribution_banned") {
    return res.status(423).json({
      ok: false, banned: true, reason: "subscription_distribution_banned",
      message: "تم إيقاف هذا الاشتراك بعد اكتشاف محاولة فتح رابط الاشتراك من جهاز آخر. تواصل مع الإدارة."
    });
  }
  if (decision.status === "expired") {
    return res.status(410).json({ ok: false, expired: true, reason: "code_expired", message: "انتهت صلاحية هذا الاشتراك." });
  }
  if (decision.status === "maintenance") return res.status(503).type("text/plain").send("Le service est temporairement indisponible.");
  return res.json({
    ok: true,
    filename: decision.filename,
    expires_at: decision.expires_at,
    key_suffix: decision.key_suffix
  });
});

// HAPP REDLINE site-only verification. It does not issue HAX subscription URLs.
app.post("/api/public/happ-site/verify", happSiteGatewayAuth, happSiteVerifyLimiter, siteIpGate, async (req, res) => {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  const code = normalizeHappSiteCode(req.body?.code);
  const deviceId = String(req.body?.device_id || "").trim();
  if (!isHappSiteCode(code)) return res.json({ valid: false, reason: "invalid_format" });
  if (deviceId.length < 16 || deviceId.length > 128 || !/^[A-Za-z0-9_-]+$/.test(deviceId)) {
    return res.json({ valid: false, reason: "missing_params" });
  }

  const codeHash = happSiteCodeHash(code);
  const deviceHash = sha256(deviceId);
  const decision = await mutateStore(store => {
    const key = store.happSiteKeys.find(item => item.codeHash === codeHash);
    if (!key) return { valid: false, reason: "code_not_found" };
    if (key.isActive === false) return { valid: false, reason: "code_disabled", keySuffix: key.codeSuffix };
    const now = Date.now();
    if (key.expiresAt && Date.parse(key.expiresAt) <= now) {
      return { valid: false, reason: "code_expired", keySuffix: key.codeSuffix };
    }
    if (key.deviceHash && key.deviceHash !== deviceHash) {
      return { valid: false, reason: "key_locked_another_device", keySuffix: key.codeSuffix, keyId: key.id };
    }
    const firstActivation = !key.deviceHash;
    if (firstActivation) {
      key.deviceHash = deviceHash;
      key.firstActivatedAt = new Date(now).toISOString();
      key.expiresAt = new Date(now + Number(key.durationMs || 0)).toISOString();
    }
    key.lastSeenAt = new Date(now).toISOString();
    return {
      valid: true,
      firstActivation,
      keyId: key.id,
      keySuffix: key.codeSuffix,
      expires_at: key.expiresAt,
      started: true,
      duration_label: key.durationLabel
    };
  });

  if (!decision.valid) {
    const reason = String(decision.reason || "verification_failed");
    const eventType = reason === "key_locked_another_device"
      ? "happ_site_key_device_mismatch"
      : "happ_site_key_invalid_attempt";
    await recordSecurityEvent({
      actorRole: "client",
      eventType,
      targetType: "happ_site_key",
      targetId: decision.keyId || null,
      metadata: { keySuffix: String(decision.keySuffix || code.slice(-4)), reason },
      notify: reason === "key_locked_another_device",
      alertOnRepeated: reason !== "key_locked_another_device"
    });
    return res.json({ valid: false, reason });
  }

  if (decision.firstActivation) {
    await recordSecurityEvent({
      actorRole: "client",
      eventType: "happ_site_key_activated",
      targetType: "happ_site_key",
      targetId: decision.keyId,
      metadata: { keySuffix: String(decision.keySuffix || "") }
    });
  }
  return res.json({
    valid: true,
    expires_at: decision.expires_at,
    started: decision.started,
    duration_label: decision.duration_label
  });
});

app.post("/api/verify", verifyLimiter, siteIpGate, async (req, res) => {
  const code = normalizeLicenseCode(req.body?.code);
  const deviceId = String(req.body?.device_id || "").trim();
  res.setHeader("Accept-CH", "Sec-CH-UA-Model, Sec-CH-UA-Platform");
  res.setHeader("Vary", "User-Agent, Sec-CH-UA-Model");
  const rawModel = String(req.body?.device_model || "").trim();
  const rawPlatform = String(req.body?.device_platform || req.get("sec-ch-ua-platform") || "").trim();
  const hintedModel = String(req.get("sec-ch-ua-model") || "").replace(/^"|"$/g, "").trim();
  const uaModel = inferDeviceFromUserAgent(req.get("user-agent"));
  const suppliedModel = rawModel && rawModel !== "الموديل غير متاح من المتصفح" ? rawModel : "";
  const deviceModel = (suppliedModel || hintedModel || uaModel).replace(/[<>\u0000-\u001f]/g, "").slice(0, 80);
  const devicePlatform = rawPlatform.replace(/[<>\u0000-\u001f]/g, "").slice(0, 40);
  if (!isSupportedLicenseCode(code)) return res.json({ valid: false, reason: "invalid_format" });
  if (deviceId.length < 8 || deviceId.length > 200) return res.json({ valid: false, reason: "missing_params" });

  const result = await mutateStore(store => {
    if (store.settings.maintenance.client) return { valid: false, reason: "maintenance" };
    const key = store.keys.find(item => normalizeLicenseCode(item.code) === code);
    if (!key) return { valid: false, reason: "code_not_found" };
    const existingActivation = store.activations.find(item => item.keyId === key.id);
    if (isRequestSiteBanned(store, req) || isActivationSiteBanned(store, existingActivation)) {
      return { valid: false, reason: "user_banned", message: SITE_BANNED_ACCESS_MESSAGE };
    }
    if (key.accessMessageBlocked === true) return {
      valid: false, reason: "custom_access_message",
      message: key.accessMessage || KEY_EXPIRED_CUSTOM_MESSAGE
    };
    if (key.banReason === "subscription_distribution") return { valid: false, reason: "subscription_distribution_banned" };
    if (key.isActive === false) return { valid: false, reason: "code_disabled" };
    if (key.expiresAt && new Date(key.expiresAt).getTime() <= Date.now()) return { valid: false, reason: "code_expired" };

    if (key.expiresAt && Date.parse(key.expiresAt) <= Date.now()) return { valid: false, reason: "code_expired" };

    let wasNewActivation = false;
    let activation = store.activations.find(item => item.keyId === key.id && item.deviceId === deviceId);
    if (activation) {
      if (deviceModel !== "الموديل غير متاح") activation.deviceModel = deviceModel;
      if (devicePlatform) activation.devicePlatform = devicePlatform;
      activation.visitorHash = req.haxVisitorHash || activation.visitorHash || null;
      activation.lastIp = req.haxSiteIp || requestClientIp(req) || activation.lastIp || "";
    } else {
      const alreadyBound = store.activations.find(item => item.keyId === key.id);
      if (alreadyBound) {
        // A plain key entry on another browser/device is a normal device lock,
        // not proof that the encrypted Happ subscription URL was distributed.
        // Keep the owner's activation and key active; only a mismatched Happ HWID
        // request at the private subscription gateway triggers the distribution ban.
        return { valid: false, reason: "key_locked_another_device" };
      }
      activation = {
        id: newId(), keyId: key.id, deviceId, deviceModel, devicePlatform,
        visitorHash: req.haxVisitorHash || null,
        lastIp: req.haxSiteIp || requestClientIp(req) || "",
        activatedAt: new Date().toISOString()
      };
      store.activations.push(activation);
      wasNewActivation = true;
    }

    activation.lastSeenAt = new Date().toISOString();
    if (!key.expiresAt) key.expiresAt = new Date(Date.now() + Number(key.durationMs || 0)).toISOString();
    if (Date.parse(key.expiresAt) <= Date.now()) return { valid: false, reason: "code_expired" };

    const subscriptionToken = getOrCreateSubscriptionToken(activation);
    return {
      valid: true,
      expires_at: key.expiresAt,
      max_devices: key.devices,
      activationId: activation.id,
      subscriptionToken,
      happ_url: activation.happUrlEncrypted || null,
      happ_url_base: String(activation.happUrlBase || ""),
      auditKeyId: key.id,
      auditKeySuffix: String(key.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4).toUpperCase(),
      wasNewActivation
    };
  });

  if (!result.valid) {
    if (result.reason === "key_locked_another_device" || result.reason === "subscription_distribution_banned") {
      const suffix = String(req.body?.code || "").replace(/[^A-Za-z0-9]/g, "").slice(-4).toUpperCase();
      await recordSecurityEvent({
        actorRole: "client", eventType: result.reason, targetType: "key",
        metadata: { keySuffix: suffix, reason: result.reason },
        notify: true
      });
    }
    return res.json(result);
  }
  if (result.wasNewActivation) {
    await recordSecurityEvent({
      actorRole: "client", eventType: "key_activated", targetType: "key", targetId: result.auditKeyId,
      metadata: { keySuffix: result.auditKeySuffix, deviceModel, platform: devicePlatform }
    });
    await recordSecurityAttack(req, {
      category: "key_activated", severity: "info",
      indicators: ["new_key_activation"], clientType: "browser_or_unknown",
      keySuffix: result.auditKeySuffix,
      keyFingerprint: sha256(normalizeLicenseCode(code)).slice(0, 20),
      attemptedKey: code, deviceModel, username: ""
    }, 200, "Nacer_Website", { forceAlert: true });
  }
  let happUrl = result.happ_url;
  if (!happUrl || !happUrl.startsWith("happ://crypt5/") || result.happ_url_base !== SUBSCRIPTION_PUBLIC_BASE_URL) {
    const subscriptionUrl = SUBSCRIPTION_PUBLIC_BASE_URL + "/s/" + encodeURIComponent(result.subscriptionToken);
    try {
      happUrl = await createHappEncryptedLink(subscriptionUrl);
    } catch (error) {
      console.error("Happ encrypted link creation failed:", error.message);
      return res.status(503).json({
        valid: false,
        reason: "happ_link_unavailable",
        error: "تعذر إنشاء رابط Happ المشفّر حالياً. حاول مرة أخرى."
      });
    }

    const saved = await mutateStore(store => {
      const activation = store.activations.find(item => item.id === result.activationId);
      const key = activation && store.keys.find(item => item.id === activation.keyId);
      if (!activation || activation.subscriptionTokenHash !== sha256(result.subscriptionToken) ||
          !key || key.isActive === false || !key.expiresAt || Date.parse(key.expiresAt) <= Date.now()) return false;
      if (!activation.happUrlEncrypted || String(activation.happUrlBase || "") !== SUBSCRIPTION_PUBLIC_BASE_URL) {
        activation.happUrlEncrypted = happUrl;
        activation.happUrlBase = SUBSCRIPTION_PUBLIC_BASE_URL;
      }
      happUrl = activation.happUrlEncrypted;
      return true;
    });
    if (!saved) return res.json({ valid: false, reason: "code_disabled" });
  }

  return res.json({
    valid: true,
    expires_at: result.expires_at,
    max_devices: result.max_devices,
    happ_url: happUrl
  });
});


function isValidWebPushSubscription(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  let endpoint;
  try { endpoint = new URL(String(value.endpoint || "")); } catch { return false; }
  return endpoint.protocol === "https:" &&
    endpoint.href.length <= 4096 &&
    value.keys && typeof value.keys.p256dh === "string" &&
    value.keys.p256dh.length >= 40 && value.keys.p256dh.length <= 200 &&
    typeof value.keys.auth === "string" &&
    value.keys.auth.length >= 16 && value.keys.auth.length <= 100;
}

app.post("/api/push/vapid-public-key", siteIpGate, async (_req, res) => {
  if (!pushNotificationsReady || !PUSH_VAPID_PUBLIC_KEY) {
    return res.status(503).json({ error: "خدمة إشعارات HAX غير مهيأة حالياً." });
  }
  return res.json({ publicKey: PUSH_VAPID_PUBLIC_KEY });
});

app.post("/api/push/subscribe", verifyLimiter, siteIpGate, async (req, res) => {
  if (!pushNotificationsReady) return res.status(503).json({ error: "خدمة إشعارات HAX غير مهيأة حالياً." });
  const code = normalizeLicenseCode(req.body?.code);
  const deviceId = String(req.body?.device_id || "").trim();
  const incoming = req.body?.subscription;
  if (!isSupportedLicenseCode(code) || deviceId.length < 8 || deviceId.length > 200 || !isValidWebPushSubscription(incoming)) {
    return res.status(400).json({ error: "بيانات تفعيل الإشعارات غير صالحة." });
  }
  const endpoint = new URL(incoming.endpoint).href;
  const subscription = {
    endpoint,
    expirationTime: Number.isFinite(Number(incoming.expirationTime)) ? Number(incoming.expirationTime) : null,
    keys: { p256dh: incoming.keys.p256dh, auth: incoming.keys.auth }
  };
  const result = await mutateStore(store => {
    if (isRequestSiteBanned(store, req)) return { error: SITE_BANNED_ACCESS_MESSAGE, status: 403 };
    const key = store.keys.find(item => normalizeLicenseCode(item.code) === code);
    if (!key || key.isActive === false || key.accessMessageBlocked === true ||
        key.banReason === "subscription_distribution" ||
        !key.expiresAt || Date.parse(key.expiresAt) <= Date.now()) {
      return { error: "المفتاح غير نشط أو منتهي الصلاحية.", status: 403 };
    }
    const activation = store.activations.find(item => item.keyId === key.id && item.deviceId === deviceId);
    if (!activation || isActivationSiteBanned(store, activation)) {
      return { error: "يجب تفعيل المفتاح على هذا الجهاز أولاً.", status: 403 };
    }
    const list = Array.isArray(activation.pushSubscriptions) ? activation.pushSubscriptions : [];
    activation.pushSubscriptions = list.filter(item => item && item.endpoint !== endpoint).slice(-2);
    activation.pushSubscriptions.push(subscription);
    return { ok: true, subscriptions: activation.pushSubscriptions.length };
  });
  if (result.error) return res.status(result.status || 400).json({ error: result.error });
  return res.json({ ok: true, subscriptions: result.subscriptions });
});

app.post("/api/push/unsubscribe", verifyLimiter, siteIpGate, async (req, res) => {
  const code = normalizeLicenseCode(req.body?.code);
  const deviceId = String(req.body?.device_id || "").trim();
  const endpoint = String(req.body?.endpoint || "");
  if (!isSupportedLicenseCode(code) || deviceId.length < 8 || deviceId.length > 200 || endpoint.length > 4096) {
    return res.status(400).json({ error: "بيانات إلغاء الإشعارات غير صالحة." });
  }
  await mutateStore(store => {
    const key = store.keys.find(item => normalizeLicenseCode(item.code) === code);
    const activation = key && store.activations.find(item => item.keyId === key.id && item.deviceId === deviceId);
    if (activation && Array.isArray(activation.pushSubscriptions)) {
      activation.pushSubscriptions = activation.pushSubscriptions.filter(item => item.endpoint !== endpoint);
    }
  });
  return res.json({ ok: true });
});

let pushSchedulerRunning = false;
async function runExpiryPushScheduler() {
  if (!pushNotificationsReady || pushSchedulerRunning) return;
  pushSchedulerRunning = true;
  try {
    const now = Date.now();
    const snapshot = await readStore();
    const keyMap = new Map(snapshot.keys.map(key => [key.id, key]));
    for (const activation of snapshot.activations) {
      const key = keyMap.get(activation.keyId);
      if (!key || key.isActive === false || key.accessMessageBlocked === true ||
          key.banReason === "subscription_distribution" || !key.expiresAt) continue;
      const expiry = Date.parse(key.expiresAt);
      const remaining = expiry - now;
      if (!Number.isFinite(expiry) || remaining <= 0 || remaining > PUSH_REMINDER_WINDOW_MS) continue;
      const subscriptions = Array.isArray(activation.pushSubscriptions) ? activation.pushSubscriptions : [];
      if (!subscriptions.length) continue;
      const lastSent = Date.parse(activation.pushLastReminderAt || "") || 0;
      if (lastSent && now - lastSent < PUSH_REMINDER_REPEAT_MS) continue;

      const claimed = await mutateStore(store => {
        const current = store.activations.find(item => item.id === activation.id);
        if (!current || !Array.isArray(current.pushSubscriptions) || !current.pushSubscriptions.length) return [];
        const previous = Date.parse(current.pushLastReminderAt || "") || 0;
        if (previous && now - previous < PUSH_REMINDER_REPEAT_MS) return [];
        current.pushLastReminderAt = new Date(now).toISOString();
        return current.pushSubscriptions.slice();
      });
      if (!claimed.length) continue;

      const payload = JSON.stringify({
        title: "HAX_NON_ROOT · تنبيه انتهاء المفتاح",
        body: "🚨 تبقّت ساعة أو أقل على انتهاء مفتاحك. جدّد الآن لتجنب انقطاع الخدمة.",
        url: "https://t.me/Nacer_22",
        tag: "hax-expiry-" + String(key.id).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24)
      });
      await Promise.all(claimed.map(async subscription => {
        try {
          await webpush.sendNotification(subscription, payload, {
            TTL: 300,
            urgency: "high",
            topic: "hax" + String(key.id).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24)
          });
        } catch (error) {
          const status = Number(error && error.statusCode);
          if (status === 404 || status === 410) {
            await mutateStore(store => {
              const current = store.activations.find(item => item.id === activation.id);
              if (current && Array.isArray(current.pushSubscriptions)) {
                current.pushSubscriptions = current.pushSubscriptions.filter(item => item.endpoint !== subscription.endpoint);
              }
            });
          } else {
            console.warn("[HAX_PUSH] Delivery failed:", status || "unknown");
          }
        }
      }));
    }
  } catch (error) {
    console.error("[HAX_PUSH] Scheduler failed:", error.message);
  } finally {
    pushSchedulerRunning = false;
  }
}

app.use((req, res, next) => {
  if (req.path.endsWith(".html") || req.path.endsWith(".js") || req.path.endsWith(".css")) {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
  }
  next();
});
app.use(express.static(PUBLIC_DIR, { extensions: ["html"] }));
app.use((error, _req, res, _next) => {
  if (res.headersSent) return;
  if (error.type === "entity.parse.failed") return res.status(400).json({ error: "صيغة البيانات غير صالحة." });
  if (error.type === "entity.too.large") return res.status(413).json({ error: "حجم الطلب أكبر من المسموح." });
  const status = error.message === "Origin is not allowed by CORS." ? 403 : 500;
  if (status === 500) console.error("Unhandled request error:", error.message);
  res.status(status).json({ error: status === 403 ? "هذا النطاق غير مسموح." : "حدث خطأ داخلي." });
});

async function start() {
  await fs.mkdir(path.dirname(DATA_FILE), { recursive: true });
  try { await fs.access(DATA_FILE); }
  catch { await writeStore(emptyStore()); }

  // One-time-on-start compatibility migration: enforce one activation per key.
  // Keep the oldest registered device; removed activations' opaque URLs become decoys.
  const migration = await mutateStore(store => {
    for (const key of store.keys) key.devices = 1;
    const seenKeys = new Set();
    const ordered = store.activations.slice().sort((a, b) => {
      const aTime = Date.parse(a.activatedAt || "") || 0;
      const bTime = Date.parse(b.activatedAt || "") || 0;
      return aTime - bTime;
    });
    const before = ordered.length;
    store.activations = ordered.filter(activation => {
      if (seenKeys.has(activation.keyId)) return false;
      seenKeys.add(activation.keyId);
      return true;
    });
    return { revokedLegacyDeviceLinks: before - store.activations.length };
  });
  if (migration.revokedLegacyDeviceLinks) {
    console.warn("Single-device migration revoked " + migration.revokedLegacyDeviceLinks + " additional activation(s).");
  }

  if (PUSH_VAPID_PUBLIC_KEY && PUSH_VAPID_PRIVATE_KEY) {
    try {
      webpush.setVapidDetails("https://haxnonroot.pages.dev/", PUSH_VAPID_PUBLIC_KEY, PUSH_VAPID_PRIVATE_KEY);
      pushNotificationsReady = true;
      console.log("[HAX_PUSH] Expiry reminders enabled (60-minute window, 15-minute repeat).");
    } catch (error) {
      console.error("[HAX_PUSH] VAPID configuration invalid:", error.message);
    }
  } else {
    console.warn("[HAX_PUSH] VAPID keys are not configured; push reminders are disabled.");
  }

  app.listen(PORT, () => console.log("HAX_RESELLER listening on port " + PORT));
  const pushTimer = setInterval(() => { runExpiryPushScheduler().catch(() => {}); }, 60 * 1000);
  pushTimer.unref();
  setTimeout(() => { runExpiryPushScheduler().catch(() => {}); }, 15000).unref();
  const securityTimer = setInterval(() => { runSecurityMaintenance().catch(() => {}); }, 60 * 60 * 1000);
  securityTimer.unref();
  setTimeout(() => { runSecurityMaintenance().catch(() => {}); }, 15000).unref();
}
start().catch(error => { console.error("Startup failed:", error); process.exit(1); });
