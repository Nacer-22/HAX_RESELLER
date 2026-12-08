"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const {
  MAX_AUDIT_LOGS, isVpnOrProxyResult, parseBackupKey, sanitizeAuditMetadata, appendAuditLog,
  encryptBackup, decryptBackup, unlinkKey, AUTO_SITE_BAN_DURATION_MS,
  isActiveSiteBan, isSiteBanMatch, shouldAutoBanVisitor
} = require("../security-utils");

test("audit metadata only preserves the allowlisted safe fields", () => {
  const metadata = sanitizeAuditMetadata({
    keySuffix: "Nacer-ABCD", reason: "key_locked_another_device",
    password: "must-not-appear", token: "secret", happUrl: "happ://private",
    rawHwid: "private-hwid", route: "/api/admin/keys/:id"
  });
  assert.deepEqual(metadata, {
    keySuffix: "ABCD", reason: "key_locked_another_device", route: "/api/admin/keys/:id"
  });
});

test("audit log is capped at 10,000 records", () => {
  const store = { auditLogs: [] };
  for (let i = 0; i < MAX_AUDIT_LOGS + 5; i++) {
    appendAuditLog(store, { eventType: "test_event", metadata: { count: i } });
  }
  assert.equal(store.auditLogs.length, MAX_AUDIT_LOGS);
  assert.equal(store.auditLogs[0].metadata.count, 5);
  assert.equal(store.auditLogs.at(-1).metadata.count, MAX_AUDIT_LOGS + 4);
});

test("backup encryption round-trips JSON and rejects tampering", () => {
  const key = crypto.randomBytes(32);
  const source = Buffer.from(JSON.stringify({ keys: [{ id: "x" }], ok: true }));
  const encrypted = encryptBackup(source, key);
  assert.deepEqual(decryptBackup(encrypted, key), source);
  const tampered = Buffer.from(encrypted);
  tampered[tampered.length - 1] ^= 1;
  assert.throws(() => decryptBackup(tampered, key));
});

test("subscription backup passes the configured key into encryption", () => {
  const source = fs.readFileSync(require.resolve("../server"), "utf8");
  assert.match(
    source,
    /encryptBackup\(Buffer\.isBuffer\(content\) \? content : Buffer\.from\(content\),\s*key\)/
  );
});

test("backup key is accepted only as exactly 64 hexadecimal characters", () => {
  assert.equal(parseBackupKey("x".repeat(64)), null);
  assert.equal(parseBackupKey("a".repeat(63)), null);
  assert.equal(parseBackupKey("a".repeat(64)).length, 32);
});

test("unlink removes binding and only clears distribution ban, preserving manual disable", () => {
  const store = {
    keys: [
      { id: "banned", isActive: false, banReason: "subscription_distribution", devices: 1 },
      { id: "manual", isActive: false, banReason: "manual_admin", devices: 1 }
    ],
    activations: [{ keyId: "banned" }, { keyId: "manual" }]
  };
  const one = unlinkKey(store, "banned");
  assert.equal(one.removed, 1);
  assert.equal(one.key.isActive, true);
  assert.equal(one.key.banReason, undefined);
  assert.equal(store.activations.length, 1);
  const two = unlinkKey(store, "manual");
  assert.equal(two.key.isActive, false);
  assert.equal(two.key.banReason, "manual_admin");
});


test("VPN detector recognizes explicit VPN, proxy, Tor and relay flags", () => {
  assert.equal(isVpnOrProxyResult({ is_vpn: true }), true);
  assert.equal(isVpnOrProxyResult({ is_proxy: true }), true);
  assert.equal(isVpnOrProxyResult({ is_tor: true }), true);
  assert.equal(isVpnOrProxyResult({ is_relay: true }), true);
});

test("VPN detector recognizes documented VPN verdict threshold and Tor exit signals", () => {
  assert.equal(isVpnOrProxyResult({ verdict: "vpn_detected", score: 0.99 }), true);
  assert.equal(isVpnOrProxyResult({ verdict: "vpn_likely", score: 0.60 }), true);
  assert.equal(isVpnOrProxyResult({ verdict: "vpn_likely", score: 0.59 }), false);
  assert.equal(isVpnOrProxyResult({ signals: [{ type: "tor_exit", matched: true }] }), true);
});

test("VPN detector does not block a clean or hosting-only IP", () => {
  assert.equal(isVpnOrProxyResult({ verdict: "clean", score: 0, is_vpn: false, is_hosting: true }), false);
  assert.equal(isVpnOrProxyResult({ verdict: "suspicious", score: 0.55, is_vpn: false }), false);
  assert.equal(isVpnOrProxyResult(null), false);
  assert.equal(isVpnOrProxyResult("vpn_detected"), false);
});


test("automatic attack bans are visitor-scoped, temporary, and never block a shared IP", () => {
  const now = Date.parse("2026-12-08T09:00:00.000Z");
  const store = { siteBans: [{
    id: "auto", type: "automatic_attack", ip: "203.0.113.8",
    visitorHash: "visitor-A", createdAt: "2026-12-08T08:45:00.000Z",
    expiresAt: "2026-12-08T09:15:00.000Z", active: true
  }] };

  assert.equal(AUTO_SITE_BAN_DURATION_MS, 30 * 60 * 1000);
  assert.equal(isSiteBanMatch(store, "203.0.113.8", "visitor-A", now), true);
  assert.equal(isSiteBanMatch(store, "203.0.113.8", "visitor-B", now), false);
  assert.equal(isSiteBanMatch(store, "203.0.113.8", null, now), false);
});

test("manual IP bans remain IP-wide while automatic legacy bans expire", () => {
  const now = Date.parse("2026-12-08T09:00:00.000Z");
  const manual = { siteBans: [{
    type: "manual", ip: "203.0.113.9", active: true
  }] };
  assert.equal(isSiteBanMatch(manual, "203.0.113.9", "unrelated-visitor", now), true);

  const legacyAuto = { siteBans: [{
    type: "automatic_attack", ip: "203.0.113.10",
    visitorHash: "visitor-C", createdAt: "2026-12-08T08:29:59.000Z", active: true
  }] };
  assert.equal(isActiveSiteBan(legacyAuto.siteBans[0], now), false);
  assert.equal(isSiteBanMatch(legacyAuto, "203.0.113.10", "visitor-C", now), false);
});

test("automatic bans require repeated severe signals from the same visitor", () => {
  const visitorHash = "visitor-D";
  const events = (severity, category, count) =>
    Array.from({ length: count }, () => ({ visitorHash, severity, category }));

  assert.equal(shouldAutoBanVisitor(events("critical", "sql_injection", 1), visitorHash), false);
  assert.equal(shouldAutoBanVisitor(events("critical", "sql_injection", 2), visitorHash), false);
  assert.equal(shouldAutoBanVisitor(events("critical", "sql_injection", 3), visitorHash), true);
  assert.equal(shouldAutoBanVisitor([
    ...events("high", "automated_scanner_probe", 3),
    ...events("high", "path_traversal", 3)
  ], visitorHash), true);
  assert.equal(shouldAutoBanVisitor(events("high", "path_traversal", 6), visitorHash), false);
  assert.equal(shouldAutoBanVisitor(events("info", "script_or_cli_access", 10), visitorHash), false);
  assert.equal(shouldAutoBanVisitor(events("critical", "sql_injection", 10), null), false);
});
