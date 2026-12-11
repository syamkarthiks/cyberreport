# CyberReport — Phishing & Suspicious Link / Email Detector

CyberReport is a zero-dependency Node.js web application built for **students and companies** to verify suspicious links, Telegram/IP-grabber URLs, and phishing emails using live public threat-intelligence APIs and behavioral heuristics.

## Features

- **Website / Link Scanner**:
  - **Free Keyless APIs**: `urlscan.io`, `AlienVault OTX`, `PhishStats`, `Shodan InternetDB`, `ip-api.com` (Geo/ISP/ASN), `Wayback Machine`, `Google DNS-over-HTTPS` (`A`, `NS`), `ICANN RDAP`, `abuse.ch URLhaus`, and `crt.sh`.
  - **Optional Keyed APIs**: `VirusTotal` (`VIRUSTOTAL_API_KEY`) and `Google Safe Browsing` (`GOOGLE_SAFE_BROWSING_API_KEY`).
  - **Behavioral & Script Inspection**: Detects `getUserMedia` (camera/mic), `getBattery`, `geolocation`, `api.telegram.org` bot exfiltration, IP-harvesting scripts, brand lookalikes, and high-abuse free hosting subdomains (`serv00.net`, `trycloudflare.com`, etc.).
- **Email Analyzer**:
  - Checks `MX`, `SPF`, and `DMARC` DNS records, domain age (`RDAP`), disposable/spam status (`Disify` & `EVA`), brand typosquatting, and optional email-body phishing lures + embedded links.
- **Mobile-Responsive UI**: Works cleanly on desktop and mobile browsers, with one-click summary copy and JSON report export.

## Run Locally

Requires **Node.js 18+**:

```bash
node server.js
```

Open `http://localhost:3000` (or set `PORT=3001`).

Run tests:

```bash
node --test tests/cyberreport.test.js
```

## Deploy to Render (from GitHub)

1. Push this repository to **GitHub**.
2. In the [Render Dashboard](https://dashboard.render.com/), click **New +** -> **Web Service** (or **Blueprint** to auto-read `render.yaml`).
3. Connect your GitHub repository.
4. Confirm settings:
   - **Runtime**: `Node`
   - **Build Command**: `npm install --omit=dev || true` (no external npm packages required)
   - **Start Command**: `node server.js`
   - **Health Check Path**: `/api/health`
5. *(Optional)* Add `VIRUSTOTAL_API_KEY` or `GOOGLE_SAFE_BROWSING_API_KEY` under **Environment Variables**.
6. Click **Deploy Web Service**.
