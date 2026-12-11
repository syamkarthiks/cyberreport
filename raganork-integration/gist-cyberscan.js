// CyberScan WhatsApp Report Bridge for Raganork-MD (v7.5.13 / Baileys 7.2.0)
// Upload this single file to https://gist.github.com (e.g., cyberscan.js)
// Install in WhatsApp using: .install https://gist.github.com/YOUR_USER/YOUR_GIST_ID
//
// Required Raganork-MD Environment Variables (on Render):
//   CYBERREPORT_URL=https://your-cyberreport-site.onrender.com
//   CYBERSCAN_API_KEY=your_private_secret_here

const { Module } = require("../main");
const axios = require("axios");

const POLL_INTERVAL_MS = 5000;
let activeClient = null;
let pollTimer = null;
let isPolling = false;
let lastPollError = null;
let sentCount = 0;

function sanitizeText(value, maxLen = 200) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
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

async function pollAndSend() {
  if (isPolling || !activeClient) return;
  const baseUrl = String(process.env.CYBERREPORT_URL || "").trim().replace(/\/+$/, "");
  const apiKey = String(process.env.CYBERSCAN_API_KEY || "").trim();
  if (!baseUrl || !apiKey) return;

  isPolling = true;
  try {
    const res = await axios.get(`${baseUrl}/api/whatsapp/pending`, {
      headers: { "x-api-key": apiKey },
      timeout: 8000,
    });

    lastPollError = null;
    const jobs = Array.isArray(res.data?.jobs) ? res.data.jobs : [];
    for (const job of jobs) {
      const digits = String(job.whatsappNumber || "").replace(/[^\d]/g, "");
      if (digits.length < 10 || digits.length > 15) continue;

      try {
        if (typeof activeClient.onWhatsApp === "function") {
          const check = await activeClient.onWhatsApp(digits);
          if (Array.isArray(check) && check.length > 0 && check[0]?.exists === false) {
            continue;
          }
        }
        const jid = `${digits}@s.whatsapp.net`;
        const text = formatWhatsAppReport(job);
        await activeClient.sendMessage(jid, { text });
        sentCount += 1;
      } catch (sendErr) {
        lastPollError = sendErr?.message || "Failed to send message";
      }
    }
  } catch (err) {
    lastPollError = err?.message || "Polling error";
  } finally {
    isPolling = false;
  }
}

function ensurePollerStarted(client) {
  if (client) activeClient = client;
  if (!pollTimer && activeClient) {
    pollTimer = setInterval(() => {
      pollAndSend().catch(() => {});
    }, POLL_INTERVAL_MS);
    if (typeof pollTimer.unref === "function") pollTimer.unref();
  }
}

Module(
  {
    pattern: "cyberscan ?(.*)",
    fromMe: true,
    desc: "Manage and check CyberScan website-to-WhatsApp bridge",
    use: "utility",
  },
  async (message, match) => {
    ensurePollerStarted(message.client);
    const arg = String(match?.[1] || "").trim().toLowerCase();

    if (arg === "sync" || arg === "poll") {
      await pollAndSend();
    }

    const baseUrl = String(process.env.CYBERREPORT_URL || "").trim();
    const hasKey = Boolean(String(process.env.CYBERSCAN_API_KEY || "").trim());
    const statusLines = [
      "🛡️ *CyberScan Gist Bridge Status*",
      `• Bot Socket: ${activeClient ? "✅ Connected" : "⏳ Waiting"}`,
      `• Website URL: ${baseUrl ? `✅ ${baseUrl}` : "❌ Set CYBERREPORT_URL"}`,
      `• API Key: ${hasKey ? "✅ Configured" : "❌ Set CYBERSCAN_API_KEY"}`,
      `• Reports Sent: ${sentCount}`,
      lastPollError ? `• Last Error: ${lastPollError}` : "• Last Poll: ✅ Healthy",
    ];

    await message.sendReply(statusLines.join("\n"));
  }
);

Module(
  {
    on: "message",
    fromMe: false,
    excludeFromCommands: true,
  },
  async (message) => {
    if (!activeClient && message?.client) {
      ensurePollerStarted(message.client);
    }
  }
);
