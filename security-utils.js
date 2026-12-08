"use strict";

const crypto = require("node:crypto");
const zlib = require("node:zlib");

const MAX_AUDIT_LOGS = 10000;
const BACKUP_MAGIC = Buffer.from("HAXBK1", "ascii");

const AUTO_SITE_BAN_DURATION_MS = 30 * 60 * 1000;

function isActiveSiteBan(ban, now = Date.now()) {
  if (!ban || ban.active === false) return false;
  const expiresAt = ban.expiresAt ? Date.parse(ban.expiresAt) : NaN;
  if (Number.isFinite(expiresAt)) return expiresAt > now;

  // Legacy automatic bans used to be permanent. Expire those old records too,
  // so a false positive cannot lock a visitor out forever.
  if (ban.type === "automatic_attack") {
    const createdAt = Date.parse(ban.createdAt || "");
    return Number.isFinite(createdAt) && createdAt + AUTO_SITE_BAN_DURATION_MS > now;
  }
  return true;
}

function isSiteBanMatch(store, ip, visitorHash = null, now = Date.now()) {
  const bans = Array.isArray(store?.siteBans) ? store.siteBans : [];
  const normalizedIp = String(ip || "").trim();
  const normalizedVisitorHash = String(visitorHash || "");

  return bans.some(ban => {
    if (!isActiveSiteBan(ban, now)) return false;
    const visitorMatches = Boolean(normalizedVisitorHash) && (
      String(ban.visitorHash || "") === normalizedVisitorHash ||
      (Array.isArray(ban.visitorHashes) && ban.visitorHashes.includes(normalizedVisitorHash))
    );

    // Automatic attack blocks are scoped to the browser identity, never the
    // shared public IP (mobile carriers and Wi-Fi NAT can serve many customers).
    if (ban.type === "automatic_attack") return visitorMatches;

    return (normalizedIp && String(ban.ip || "").trim() === normalizedIp) || visitorMatches;
  });
}

function shouldAutoBanVisitor(recentEvents, visitorHash) {
  if (!visitorHash || !Array.isArray(recentEvents)) return false;
  const strongEvents = recentEvents.filter(item =>
    item && item.visitorHash === visitorHash &&
    (item.severity === "high" || item.severity === "critical")
  );
  const criticalCount = strongEvents.filter(item => item.severity === "critical").length;
  const categories = new Set(strongEvents.map(item => String(item.category || "")).filter(Boolean));

  // One detection is logged and alerted, not enough to lock out a customer.
  // Repeated critical detections, or a sustained multi-pattern attack, are required.
  return criticalCount >= 3 || (strongEvents.length >= 6 && categories.size >= 2);
}


function parseBackupKey(value) {
  const raw = String(value || "").trim();
  return /^[a-f0-9]{64}$/i.test(raw) ? Buffer.from(raw, "hex") : null;
}

function sanitizeAuditMetadata(input) {
  const source = input && typeof input === "object" && !Array.isArray(input) ? input : {};
  const allowed = {
    keySuffix: v => String(v).replace(/[^A-Za-z0-9]/g, "").slice(-4).toUpperCase(),
    method: v => String(v).toUpperCase().slice(0, 8),
    route: v => String(v).replace(/[^/A-Za-z0-9:_-]/g, "").slice(0, 100),
    reason: v => String(v).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 48),
    httpStatus: v => Number.isInteger(Number(v)) ? Number(v) : null,
    count: v => Number.isSafeInteger(Number(v)) && Number(v) >= 0 ? Number(v) : null,
    durationMs: v => Number.isSafeInteger(Number(v)) && Number(v) >= 0 ? Number(v) : null,
    deviceModel: v => String(v).replace(/[<>\u0000-\u001f]/g, "").slice(0, 60),
    platform: v => String(v).replace(/[^A-Za-z0-9 _.-]/g, "").slice(0, 30),
    source: v => String(v).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 30),
    backupId: v => String(v).replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 100),
    sizeBytes: v => Number.isSafeInteger(Number(v)) && Number(v) >= 0 ? Number(v) : null,
    amount: v => Number.isFinite(Number(v)) ? Number(Number(v).toFixed(2)) : null,
    isActive: v => Boolean(v)
  };
  const safe = {};
  for (const [key, transform] of Object.entries(allowed)) {
    if (Object.prototype.hasOwnProperty.call(source, key)) {
      try {
        const value = transform(source[key]);
        if (value !== null && value !== "") safe[key] = value;
      } catch {}
    }
  }
  return safe;
}

function createAuditRecord(event) {
  const e = event && typeof event === "object" ? event : {};
  const eventType = String(e.eventType || "system_event").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || "system_event";
  const role = ["admin", "reseller", "client", "system", "anonymous"].includes(e.actorRole) ? e.actorRole : "system";
  const cleanId = value => String(value || "").replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || null;
  return {
    id: crypto.randomUUID(),
    at: new Date().toISOString(),
    actorRole: role,
    actorId: cleanId(e.actorId),
    eventType,
    targetType: ["key", "reseller", "settings", "backup", "system"].includes(e.targetType) ? e.targetType : "system",
    targetId: cleanId(e.targetId),
    metadata: sanitizeAuditMetadata(e.metadata)
  };
}

function appendAuditLog(store, event) {
  if (!Array.isArray(store.auditLogs)) store.auditLogs = [];
  const record = createAuditRecord(event);
  store.auditLogs.push(record);
  if (store.auditLogs.length > MAX_AUDIT_LOGS) {
    store.auditLogs.splice(0, store.auditLogs.length - MAX_AUDIT_LOGS);
  }
  return record;
}

function encryptBackup(jsonBuffer, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error("BACKUP_KEY_INVALID");
  const compressed = zlib.gzipSync(Buffer.from(jsonBuffer), { level: 9 });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(compressed), cipher.final()]);
  return Buffer.concat([BACKUP_MAGIC, iv, cipher.getAuthTag(), encrypted]);
}

function decryptBackup(payload, key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error("BACKUP_KEY_INVALID");
  const input = Buffer.from(payload);
  if (input.length < BACKUP_MAGIC.length + 12 + 16 + 1 || !input.subarray(0, BACKUP_MAGIC.length).equals(BACKUP_MAGIC)) {
    throw new Error("BACKUP_FORMAT_INVALID");
  }
  const offset = BACKUP_MAGIC.length;
  const iv = input.subarray(offset, offset + 12);
  const tag = input.subarray(offset + 12, offset + 28);
  const ciphertext = input.subarray(offset + 28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return zlib.gunzipSync(compressed);
}

function unlinkKey(store, keyId) {
  const key = (store.keys || []).find(item => item.id === keyId);
  if (!key) return null;
  const before = (store.activations || []).length;
  store.activations = (store.activations || []).filter(item => item.keyId !== keyId);
  const removed = before - store.activations.length;
  key.devices = 1;
  if (key.banReason === "subscription_distribution") {
    key.isActive = true;
    delete key.banReason;
    delete key.bannedAt;
    delete key.distributionAttempt;
  }
  return { key, removed };
}

function isVpnOrProxyResult(data) {
  const source = data && typeof data === "object" && !Array.isArray(data) ? data : {};
  const ipInfo = source.ip_info && typeof source.ip_info === "object" && !Array.isArray(source.ip_info)
    ? source.ip_info : {};
  const verdict = String(source.verdict || "").toLowerCase();
  const score = Number(source.score);
  const signals = Array.isArray(source.signals)
    ? source.signals.filter(item => item && typeof item === "object" && item.matched === true)
      .map(item => String(item.type || "").toLowerCase())
    : [];

  return source.is_vpn === true ||
    source.is_proxy === true ||
    source.is_tor === true ||
    source.is_relay === true ||
    ipInfo.is_vpn === true ||
    ipInfo.is_proxy === true ||
    ipInfo.is_tor === true ||
    ipInfo.is_relay === true ||
    verdict === "vpn_detected" ||
    (verdict === "vpn_likely" && Number.isFinite(score) && score >= 0.60) ||
    signals.includes("tor_exit");
}

module.exports = {
  MAX_AUDIT_LOGS,
  isVpnOrProxyResult,
  parseBackupKey,
  sanitizeAuditMetadata,
  createAuditRecord,
  appendAuditLog,
  encryptBackup,
  decryptBackup,
  unlinkKey,
  AUTO_SITE_BAN_DURATION_MS,
  isActiveSiteBan,
  isSiteBanMatch,
  shouldAutoBanVisitor
};
