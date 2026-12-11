// CyberScan HTTP API integration for Raganork-MD (v7.5.13 / Baileys 7.2.0)
// Drop this file into: core/cyberscan-api.js
// Does NOT modify core/private.js or create a separate Baileys connection.

const crypto = require("crypto");

const MAX_BODY_BYTES = 32 * 1024;
const RATE_LIMIT_WINDOW_MS = 60 * 1000;
const RATE_LIMIT_MAX_REQUESTS = 10;
const DUPLICATE_TTL_MS = 2 * 60 * 1000;
const SEND_TIMEOUT_MS = 15 * 1000;

const rateLimitStore = new Map();
const duplicateCache = new Map();

function isEnabled() {
  return /^(true|1|yes|on)$/i.test(String(process.env.CYBERSCAN_ENABLED || "").trim());
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function sanitizeText(value, maxLen = 200) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

function normalizePhoneNumber(raw) {
  const digits = String(raw || "").replace(/[^\d]/g, "");
  if (digits.length < 10 || digits.length > 15) {
    return null;
  }
  return digits;
}

function constantTimeEquals(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function extractApiKey(req) {
  const headerKey = req.headers["x-api-key"];
  if (headerKey) return String(headerKey).trim();
  const auth = req.headers["authorization"];
  if (auth && /^Bearer\s+/i.test(auth)) {
    return auth.replace(/^Bearer\s+/i, "").trim();
  }
  return "";
}

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "unknown";
}

function checkRateLimit(ip) {
  const now = Date.now();
  const entries = (rateLimitStore.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  if (entries.length >= RATE_LIMIT_MAX_REQUESTS) {
    rateLimitStore.set(ip, entries);
    return false;
  }
  entries.push(now);
  rateLimitStore.set(ip, entries);
  return true;
}

function isDuplicateRequest(recipientDigits, target, scannedAt) {
  const now = Date.now();
  for (const [key, expiresAt] of duplicateCache.entries()) {
    if (expiresAt <= now) duplicateCache.delete(key);
  }
  const fingerprint = crypto
    .createHash("sha256")
    .update(`${recipientDigits}|${target}|${scannedAt || ""}`)
    .digest("hex");

  if (duplicateCache.has(fingerprint)) {
    return true;
  }
  duplicateCache.set(fingerprint, now + DUPLICATE_TTL_MS);
  return false;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error("PAYLOAD_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", () => reject(new Error("READ_ERROR")));
  });
}

function riskEmoji(level) {
  const l = String(level || "").toLowerCase();
  if (l === "danger" || l === "high") return "🔴 HIGH";
  if (l === "warning" || l === "medium" || l === "suspicious") return "🟡 MEDIUM";
  return "🟢 LOW";
}

function formatWhatsAppReport(payload) {
  const name = sanitizeText(payload.name, 60) || "User";
  const target = sanitizeText(payload.target, 180);
  const typeLabel = payload.type === "email" ? "Email Address" : "Website URL";
  const status = sanitizeText(payload.status, 80) || "Analyzed";
  const riskDisplay = riskEmoji(payload.riskLevel);
  const score = Number.isFinite(Number(payload.score)) ? `${Math.round(Number(payload.score))}/100` : "N/A";
  const timestamp = sanitizeText(payload.scannedAt, 64) || new Date().toISOString();

  const details = Array.isArray(payload.details)
    ? payload.details.slice(0, 6).map((d) => `• ${sanitizeText(d, 160)}`).filter(Boolean)
    : [];

  const techLines = Array.isArray(payload.technicalDetails)
    ? payload.technicalDetails.slice(0, 5).map((t) => `• ${sanitizeText(t, 140)}`).filter(Boolean)
    : [];

  const sections = [
    "🛡️ *CYBERSCAN SECURITY REPORT*",
    "",
    `Hello *${name}*! 👋`,
    "",
    "Your security scan has been completed.",
    "",
    "🔍 *SCAN INFORMATION*",
    "",
    `🌐 *Target:* ${target}`,
    `📌 *Type:* ${typeLabel}`,
    `⚠️ *Status:* ${status}`,
    `📊 *Risk Score:* ${score}`,
    `🚦 *Risk Level:* ${riskDisplay}`,
  ];

  if (details.length > 0) {
    sections.push("", "📊 *DETECTION DETAILS*", "", ...details);
  }

  if (techLines.length > 0) {
    sections.push("", "🧪 *TECHNICAL DETAILS*", "", ...techLines);
  }

  sections.push(
    "",
    `🕒 *Scan Time:* ${timestamp}`,
    "",
    "━━━━━━━━━━━━━━━━━━",
    "",
    "🛡️ *Powered by CyberScan*",
    "Automated Security Detection System"
  );

  return sections.join("\n");
}

function selectConnectedBot(manager) {
  if (!manager || typeof manager.connectedBots !== "function") return null;
  const preferredSession = String(process.env.CYBERSCAN_SESSION || "").trim();
  const connected = manager.connectedBots();
  if (!connected.length) return null;
  if (preferredSession) {
    return connected.find((b) => b.sessionId === preferredSession) || connected[0];
  }
  return connected[0];
}

async function withTimeout(promise, ms) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("WHATSAPP_SEND_TIMEOUT")), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Handles POST /api/cyberscan/report inside Raganork-MD's existing HTTP server.
 * Returns true if the request was handled, false otherwise.
 */
async function handleCyberScanRequest(req, res, manager) {
  const path = (req.url || "").split("?")[0];
  if (path !== "/api/cyberscan/report") {
    return false;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, { success: false, message: "Method not allowed" });
    return true;
  }

  if (!isEnabled()) {
    sendJson(res, 503, { success: false, message: "CyberScan API is disabled" });
    return true;
  }

  const configuredKey = String(process.env.CYBERSCAN_API_KEY || "").trim();
  const providedKey = extractApiKey(req);
  if (!configuredKey || !constantTimeEquals(providedKey, configuredKey)) {
    sendJson(res, 401, { success: false, message: "Unauthorized" });
    return true;
  }

  const clientIp = getClientIp(req);
  if (!checkRateLimit(clientIp)) {
    sendJson(res, 429, { success: false, message: "Too many requests. Please try again later." });
    return true;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    const status = err.message === "PAYLOAD_TOO_LARGE" ? 413 : 400;
    sendJson(res, status, { success: false, message: "Invalid or oversized request payload" });
    return true;
  }

  const name = sanitizeText(body.name, 60);
  const target = sanitizeText(body.target, 180);
  const recipientDigits = normalizePhoneNumber(body.whatsappNumber);

  if (!name || !target || !recipientDigits) {
    sendJson(res, 400, {
      success: false,
      message: "Valid name, target, and WhatsApp number (10-15 digits with country code) are required",
    });
    return true;
  }

  if (isDuplicateRequest(recipientDigits, target, body.scannedAt)) {
    sendJson(res, 409, { success: false, message: "Duplicate report request ignored" });
    return true;
  }

  const bot = selectConnectedBot(manager);
  if (!bot) {
    sendJson(res, 503, { success: false, message: "WhatsApp bot is not connected" });
    return true;
  }

  const jid = `${recipientDigits}@s.whatsapp.net`;
  const text = formatWhatsAppReport(body);

  try {
    if (typeof bot.sock?.onWhatsApp === "function") {
      const check = await withTimeout(bot.sock.onWhatsApp(recipientDigits), 8000);
      if (Array.isArray(check) && check.length > 0 && check[0]?.exists === false) {
        sendJson(res, 400, { success: false, message: "The provided number is not registered on WhatsApp" });
        return true;
      }
    }

    await withTimeout(bot.sendMessage(jid, { text }), SEND_TIMEOUT_MS);
    sendJson(res, 200, {
      success: true,
      message: "Security report sent successfully",
      recipient: recipientDigits,
    });
  } catch (err) {
    sendJson(res, 502, {
      success: false,
      message: "Failed to send WhatsApp report",
    });
  }

  return true;
}

module.exports = {
  handleCyberScanRequest,
  normalizePhoneNumber,
  formatWhatsAppReport,
};
