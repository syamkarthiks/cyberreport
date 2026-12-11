// Optional Raganork-MD command plugin for CyberScan status check.
// Drop this file into: plugins/cyberscan.js
// Note: In Raganork-MD v7.5.13, command plugins cannot register HTTP routes directly;
// the HTTP endpoint POST /api/cyberscan/report is handled by core/cyberscan-api.js.

const { Module } = require("../main");

Module(
  {
    pattern: "cyberscan",
    fromMe: false,
    desc: "Check CyberScan WhatsApp report API status",
    use: "utility",
  },
  async (message) => {
    const enabled = /^(true|1|yes|on)$/i.test(String(process.env.CYBERSCAN_ENABLED || "").trim());
    const hasKey = Boolean(String(process.env.CYBERSCAN_API_KEY || "").trim());
    const statusText = [
      "🛡️ *CyberScan Integration Status*",
      `• API Enabled: ${enabled ? "✅ Yes" : "❌ No"}`,
      `• API Key Configured: ${hasKey ? "✅ Yes" : "❌ No"}`,
      "• Endpoint: `POST /api/cyberscan/report`",
    ].join("\n");

    await message.sendReply(statusText);
  }
);
