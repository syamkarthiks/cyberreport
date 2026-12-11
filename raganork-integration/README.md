# CyberScan — Raganork-MD Integration Guide

**Verified against:** `souravkl11/raganork-md` (`main` branch, `v7.5.13`, `baileys@7.2.0`, `type: commonjs`).

## Option B (Easiest): Single `.install` Gist Plugin (Zero Raganork-MD Code Edits)

If your Raganork-MD bot is already deployed on Render and you want to connect it using **`.install <gist-link>`** without editing any core Raganork-MD files:

1. **Create a GitHub Gist** at [gist.github.com](https://gist.github.com/):
   - Filename: `cyberscan.js`
   - Paste the full contents of `raganork-integration/gist-cyberscan.js`
   - Click **Create secret/public gist** and copy its URL.
2. **Set Environment Variables on Render**:
   - On your **CyberReport** Render service:
     ```env
     CYBERSCAN_API_KEY=your_private_secret_here
     ```
     *(Leave `RAGANORK_API_URL` unset so CyberReport uses Queue Mode.)*
   - On your **Raganork-MD** Render service:
     ```env
     CYBERREPORT_URL=https://your-cyberreport-site.onrender.com
     CYBERSCAN_API_KEY=your_private_secret_here
     ```
3. **Install in WhatsApp**:
   Send this command from your bot owner WhatsApp (`+91 777 9879909`):
   ```text
   .install https://gist.github.com/YOUR_USER/YOUR_GIST_ID
   ```
   Then send `.cyberscan` once to activate the socket bridge and verify status!

---

## Option A (Direct Push): Server-Side Module + Optional Plugin

In Raganork-MD `v7.5.13`, command plugins (`main.js` -> `core/plugins/registry.js`) only register WhatsApp message/event handlers (`Module(info, func)`) and **cannot** register HTTP routes.  
The built-in HTTP server lives in `core/app.js` (`createServer(manager)` using Node's native `http` module).  
To avoid creating a conflicting port or a second Baileys connection—and without modifying `core/private.js`—this integration adds:

1. `core/cyberscan-api.js` — Modular HTTP handler for `POST /api/cyberscan/report` that reuses `manager.connectedBots()` and `bot.sendMessage(jid, { text })`.
2. A 2-line hook inside `core/app.js`'s `createServer(manager)`.
3. `plugins/cyberscan.js` — Optional `.cyberscan` WhatsApp command to check integration status.

## Dependencies

- **None.** Uses Node.js built-in `crypto` and Raganork-MD's existing `baileys@7.2.0` socket.

## Installation (Raganork-MD Bot)

1. Copy `raganork-integration/core/cyberscan-api.js` to `<raganork-md>/core/cyberscan-api.js`.
2. *(Optional)* Copy `raganork-integration/plugins/cyberscan.js` to `<raganork-md>/plugins/cyberscan.js`.
3. Edit `<raganork-md>/core/app.js`:

   At the top (near other `require` statements):
   ```js
   const { handleCyberScanRequest } = require("./cyberscan-api");
   ```

   Inside `createServer(manager)` (make the callback `async (req, res)`):
   ```js
   function createServer(manager) {
     return http.createServer(async (req, res) => {
       if (await handleCyberScanRequest(req, res, manager)) return;
       const path = (req.url || "").split("?")[0];
       // ...existing /health, /status, and default routes...
     });
   }
   ```
   *(Do **not** modify `core/private.js`.)*

## Environment Variables

### On Raganork-MD Bot (`config.env` or Render/hosting env)
```env
CYBERSCAN_ENABLED=true
CYBERSCAN_API_KEY=your_private_secret_here
# Optional: pin a specific session when running multiple sessions
# CYBERSCAN_SESSION=session1
# Ensure built-in server is enabled (default):
USE_SERVER=true
```

### On CyberReport Website (Render / `.env`)
```env
RAGANORK_API_URL=https://your-raganork-bot.onrender.com/api/cyberscan/report
CYBERSCAN_API_KEY=your_private_secret_here
```

## API Endpoint Documentation

### `POST /api/cyberscan/report` (Raganork-MD)

- **Headers**:
  - `Content-Type: application/json`
  - `x-api-key: <CYBERSCAN_API_KEY>` (or `Authorization: Bearer <CYBERSCAN_API_KEY>`)
- **Request Body**:
  ```json
  {
    "name": "Syam",
    "whatsappNumber": "919876543210",
    "target": "https://example.com",
    "type": "url",
    "status": "High Risk",
    "riskLevel": "danger",
    "score": 82,
    "details": ["Possible brand lookalike", "Newly registered domain (4 days old)"],
    "technicalDetails": ["Domain Age: 4 days", "SSL: Valid"],
    "scannedAt": "2026-12-11T10:30:00.000Z"
  }
  ```
- **Success Response (`200`)**:
  ```json
  {
    "success": true,
    "message": "Security report sent successfully",
    "recipient": "919876543210"
  }
  ```
- **Error Responses**:
  - `400` Invalid payload / phone number / unregistered WhatsApp number
  - `401` Unauthorized (missing or wrong API key)
  - `409` Duplicate request within 2-minute window
  - `429` Rate limit exceeded (10 requests/min per IP)
  - `503` CyberScan disabled or WhatsApp bot not connected

## Example cURL Test

```bash
curl -X POST "https://your-raganork-bot.onrender.com/api/cyberscan/report" \
  -H "Content-Type: application/json" \
  -H "x-api-key: your_private_secret_here" \
  -d '{
    "name": "Syam",
    "whatsappNumber": "919876543210",
    "target": "https://example.com",
    "type": "url",
    "status": "Low Risk / Likely Safe",
    "riskLevel": "safe",
    "score": 5,
    "details": ["Uses HTTPS protocol", "Valid SSL certificate"],
    "technicalDetails": ["Domain Age: 11000 days"],
    "scannedAt": "2026-12-11T10:30:00.000Z"
  }'
```

## Troubleshooting

- **`401 Unauthorized`**: Ensure `CYBERSCAN_API_KEY` matches exactly on both CyberReport and Raganork-MD.
- **`503 WhatsApp bot is not connected`**: Check `/status` on your Raganork-MD server to confirm at least one session has `connected: true`.
- **`400 The provided number is not registered on WhatsApp`**: Include the country code without `+` or spaces (e.g. `919876543210`).
- **Route returns `Raganork Bot is running!` (200 text/plain)**: Verify the `handleCyberScanRequest` hook was added at the top of `createServer(manager)` in `core/app.js` and `USE_SERVER` is not `"false"`.
