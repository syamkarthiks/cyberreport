const tabs = document.querySelectorAll('.mode-tab');
const urlForm = document.getElementById('url-form');
const emailForm = document.getElementById('email-form');
const urlInput = document.getElementById('url-input');
const emailInput = document.getElementById('email-input');
const emailContentInput = document.getElementById('email-content');
const errorBanner = document.getElementById('error-banner');
const loadingState = document.getElementById('loading-state');
const resultsSection = document.getElementById('results-section');

const verdictCard = document.getElementById('verdict-card');
const gaugeFill = document.getElementById('gauge-fill');
const scoreNumber = document.getElementById('score-number');
const verdictBadge = document.getElementById('verdict-badge');
const targetDisplay = document.getElementById('target-display');
const verdictTitle = document.getElementById('verdict-title');
const verdictSummary = document.getElementById('verdict-summary');
const intelGrid = document.getElementById('intel-grid');
const findingsList = document.getElementById('findings-list');
const recList = document.getElementById('rec-list');
const sourcesList = document.getElementById('sources-list');
const copyReportBtn = document.getElementById('copy-report-btn');
const downloadJsonBtn = document.getElementById('download-json-btn');
const detailsGrid = document.getElementById('details-grid');
const waToggleBtn = document.getElementById('wa-toggle-btn');
const waForm = document.getElementById('wa-form');
const waNameInput = document.getElementById('wa-name');
const waNumberInput = document.getElementById('wa-number');
const waSendBtn = document.getElementById('wa-send-btn');
const waStatus = document.getElementById('wa-status');

const historySection = document.getElementById('history-section');
const historyList = document.getElementById('history-list');
const clearHistoryBtn = document.getElementById('clear-history-btn');

const HISTORY_KEY = 'cyberreport_recent_scans';
let lastReport = null;

function setMode(mode) {
  tabs.forEach((t) => {
    const isActive = t.dataset.mode === mode;
    t.classList.toggle('active', isActive);
    t.setAttribute('aria-selected', String(isActive));
  });
  urlForm.classList.toggle('hidden', mode !== 'url');
  emailForm.classList.toggle('hidden', mode !== 'email');
  hideError();
}

tabs.forEach((tab) => {
  tab.addEventListener('click', () => setMode(tab.dataset.mode));
});

document.querySelectorAll('[data-sample-url]').forEach((btn) => {
  btn.addEventListener('click', () => {
    setMode('url');
    urlInput.value = btn.dataset.sampleUrl;
    urlForm.requestSubmit();
  });
});

document.querySelectorAll('[data-sample-email]').forEach((btn) => {
  btn.addEventListener('click', () => {
    setMode('email');
    emailInput.value = btn.dataset.sampleEmail;
    emailContentInput.value = btn.dataset.sampleContent || '';
    emailForm.requestSubmit();
  });
});

function showError(msg) {
  errorBanner.textContent = msg;
  errorBanner.classList.remove('hidden');
}

function hideError() {
  errorBanner.classList.add('hidden');
  errorBanner.textContent = '';
}

function setLoading(isLoading) {
  loadingState.classList.toggle('hidden', !isLoading);
  document.getElementById('url-submit').disabled = isLoading;
  document.getElementById('email-submit').disabled = isLoading;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildIntelCards(data) {
  const cards = [];
  if (data.type === 'url') {
    const { rdap, tls, urlhaus, urlscan, httpTrace, dns } = data.intelligence;
    cards.push({
      label: 'urlscan.io Intel',
      val: urlscan?.available
        ? (urlscan.malicious ? `Malicious (${urlscan.score})` : `${urlscan.total} scan(s) found`)
        : 'Unavailable',
      sub: urlscan?.sampleUrls?.[0] ? `Seen: ${urlscan.sampleUrls[0]}` : 'urlscan.io public search',
    });
    cards.push({
      label: 'Domain Age (RDAP)',
      val: rdap?.available && rdap.ageDays !== null ? `${rdap.ageDays} days` : 'Unavailable',
      sub: rdap?.registrar ? `Registrar: ${rdap.registrar}` : (rdap?.createdAt ? `Created ${rdap.createdAt.slice(0, 10)}` : 'Registry info not returned'),
    });
    cards.push({
      label: 'SSL / TLS Status',
      val: tls?.available ? (tls.authorized && !tls.expired ? 'Valid & Trusted' : 'Untrusted / Expired') : 'No TLS / HTTP',
      sub: tls?.issuer ? `Issuer: ${tls.issuer}` : (tls?.error || 'Unencrypted or unreachable'),
    });
    cards.push({
      label: 'Page Script & Threat Feed',
      val: httpTrace?.pageSignals?.length
        ? `${httpTrace.pageSignals.length} invasive signal(s)`
        : (urlhaus?.urlMatched || urlhaus?.hostMatched ? 'URLhaus Hit' : 'No script flags'),
      sub: httpTrace?.pageSignals?.length
        ? httpTrace.pageSignals.map((s) => s.id).join(', ')
        : (dns?.resolvedIps?.length ? `IP: ${dns.resolvedIps[0]}` : 'Checked HTML/JS & URLhaus'),
    });
  } else {
    const { mxRecords, spf, dmarc, rdap, disify, eva } = data.intelligence;
    cards.push({
      label: 'Mail Servers (MX)',
      val: mxRecords?.length ? `${mxRecords.length} configured` : 'None found',
      sub: mxRecords?.[0] || 'Cannot receive replies',
    });
    cards.push({
      label: 'SPF & DMARC Auth',
      val: spf && dmarc ? 'Both Configured' : (spf || dmarc ? 'Partial Auth' : 'Missing Both'),
      sub: `SPF: ${spf ? 'Yes' : 'No'} • DMARC: ${dmarc ? 'Yes' : 'No'}`,
    });
    cards.push({
      label: 'Domain Age (RDAP)',
      val: rdap?.available && rdap.ageDays !== null ? `${rdap.ageDays} days` : 'Unavailable',
      sub: rdap?.registrar || 'Sender domain registry',
    });
    const disposable = disify?.disposable === true || eva?.disposable === true;
    cards.push({
      label: 'Disposable / Spam API',
      val: disposable ? 'Disposable Flagged' : (disify?.available || eva?.available ? 'Not Disposable' : 'Unavailable'),
      sub: eva?.available ? `Webmail: ${eva.webmail ? 'Yes' : 'No'} • Spam: ${eva.spam ? 'Yes' : 'No'}` : 'Disify & EVA free checks',
    });
  }
  return cards;
}

function detailBox(title, rows) {
  const rowHtml = rows
    .map(
      ([k, v]) => `
      <div class="detail-row">
        <span class="detail-key">${escapeHtml(k)}</span>
        <span class="detail-val">${escapeHtml(v ?? 'N/A')}</span>
      </div>`
    )
    .join('');
  return `<div class="detail-box"><h4>${escapeHtml(title)}</h4>${rowHtml}</div>`;
}

function buildDetailsHtml(data) {
  if (data.type === 'url') {
    const { rdap, ipGeo, shodan, wayback, crtsh, tls, dns, httpTrace } = data.intelligence;
    const boxes = [];
    boxes.push(
      detailBox('Domain & Registry (RDAP)', [
        ['Base Domain', data.target.baseDomain],
        ['Registrar', rdap?.registrar || 'Unavailable'],
        ['Created', rdap?.createdAt ? rdap.createdAt.slice(0, 10) : 'Unavailable'],
        ['Expires', rdap?.expiresAt ? rdap.expiresAt.slice(0, 10) : 'Unavailable'],
        ['Nameservers', dns?.nameservers?.slice(0, 2).join(', ') || 'Unavailable'],
      ])
    );
    boxes.push(
      detailBox('Hosting & IP Geolocation', [
        ['Resolved IP', dns?.resolvedIps?.[0] || 'Unresolved'],
        ['Location', ipGeo?.available ? [ipGeo.city, ipGeo.country].filter(Boolean).join(', ') : 'Unavailable'],
        ['ISP / Org', ipGeo?.isp || ipGeo?.org || 'Unavailable'],
        ['ASN', ipGeo?.asn || 'Unavailable'],
        ['Hosting / Proxy', ipGeo?.available ? `${ipGeo.hosting ? 'Datacenter' : 'Standard'}${ipGeo.proxy ? ' • Proxy' : ''}` : 'Unavailable'],
      ])
    );
    boxes.push(
      detailBox('Infrastructure & History', [
        ['Shodan Ports', shodan?.available ? (shodan.ports.join(', ') || 'None') : 'Unavailable'],
        ['Known CVEs', shodan?.available ? String(shodan.vulns.length) : 'Unavailable'],
        ['Wayback Archive', wayback?.available ? (wayback.archived ? `Archived (${wayback.timestamp?.slice(0, 8)})` : 'No snapshots') : 'Unavailable'],
        ['crt.sh Certs', crtsh?.available ? `${crtsh.count} logged` : 'Unavailable'],
        ['Page Title', httpTrace?.pageTitle || 'None / Unreachable'],
      ])
    );
    const hdrs = httpTrace?.securityHeaders || {};
    boxes.push(
      detailBox('SSL & Link Behavior', [
        ['Protocol', data.target.protocol.toUpperCase()],
        ['SSL Valid', tls?.available ? (tls.authorized && !tls.expired ? 'Yes' : 'No') : 'No TLS'],
        ['Cert Expires', tls?.daysRemaining !== null && tls?.daysRemaining !== undefined ? `${tls.daysRemaining} days` : 'N/A'],
        ['Security Headers', `HSTS: ${hdrs.hsts ? 'Yes' : 'No'} • CSP: ${hdrs.csp ? 'Yes' : 'No'}`],
        ['Final URL', httpTrace?.finalUrl || data.target.normalizedUrl],
      ])
    );
    return boxes.join('');
  }

  const { mxRecords, spf, dmarc, rdap, disify, eva, embeddedUrls } = data.intelligence;
  return [
    detailBox('Email Authentication', [
      ['Sender Domain', data.target.domain],
      ['Free Webmail', data.target.isFreeWebmail ? 'Yes' : 'No'],
      ['MX Records', mxRecords?.length ? mxRecords.slice(0, 2).join(', ') : 'None'],
      ['SPF Policy', spf ? 'Present' : 'Missing'],
      ['DMARC Policy', dmarc ? 'Present' : 'Missing'],
    ]),
    detailBox('Domain & Reputation APIs', [
      ['Registrar', rdap?.registrar || 'Unavailable'],
      ['Domain Age', rdap?.ageDays !== null && rdap?.ageDays !== undefined ? `${rdap.ageDays} days` : 'Unavailable'],
      ['Disify Disposable', disify?.available ? String(disify.disposable) : 'Unavailable'],
      ['EVA Spam / Webmail', eva?.available ? `Spam: ${eva.spam} • Webmail: ${eva.webmail}` : 'Unavailable'],
      ['Embedded URLs', String(embeddedUrls?.length || 0)],
    ]),
  ].join('');
}

function renderReport(data) {
  lastReport = data;
  resultsSection.classList.remove('hidden');

  verdictCard.className = `result-header-card ${data.level}`;
  verdictBadge.className = `verdict-badge ${data.level}`;
  verdictBadge.textContent = data.verdict;

  const targetText = data.type === 'url' ? data.target.normalizedUrl : data.target.email;
  targetDisplay.textContent = targetText;
  verdictTitle.textContent = data.type === 'url' ? 'Website Link Security Report' : 'Email & Sender Security Report';
  verdictSummary.textContent = data.summary;

  // Gauge animation
  const circumference = 314.16;
  const offset = circumference - (data.score / 100) * circumference;
  const colorMap = { safe: '#10b981', warning: '#f59e0b', danger: '#ef4444' };
  gaugeFill.style.stroke = colorMap[data.level] || '#38bdf8';
  gaugeFill.style.strokeDashoffset = String(offset);
  scoreNumber.textContent = String(data.score);

  // Intel Cards
  const cards = buildIntelCards(data);
  intelGrid.innerHTML = cards
    .map(
      (c) => `
      <div class="intel-card">
        <div class="intel-label">${escapeHtml(c.label)}</div>
        <div class="intel-val">${escapeHtml(c.val)}</div>
        <div class="intel-sub">${escapeHtml(c.sub)}</div>
      </div>`
    )
    .join('');

  // Domain & Infrastructure Details
  detailsGrid.innerHTML = buildDetailsHtml(data);

  // Findings
  findingsList.innerHTML = data.findings
    .map(
      (f) => `
      <li class="finding-item ${escapeHtml(f.severity)}">
        <div class="finding-head">
          <span class="finding-title">${escapeHtml(f.title)}</span>
          <span class="finding-cat">${escapeHtml(f.category)}</span>
        </div>
        <div class="finding-detail">${escapeHtml(f.detail)}</div>
      </li>`
    )
    .join('');

  // Recommendations
  recList.innerHTML = data.recommendations
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join('');

  // Sources
  sourcesList.innerHTML = data.sources
    .map(
      (s) => `
      <span class="source-pill">
        <span class="dot ${s.status === 'live' ? 'live' : 'unavailable'}"></span>
        ${escapeHtml(s.name)}
      </span>`
    )
    .join('');

  saveHistory({
    type: data.type,
    target: targetText,
    score: data.score,
    verdict: data.verdict,
    level: data.level,
    scannedAt: data.scannedAt,
  });
}

function saveHistory(entry) {
  try {
    const existing = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
    const filtered = existing.filter((item) => item.target !== entry.target);
    const updated = [entry, ...filtered].slice(0, 6);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(updated));
    renderHistory();
  } catch {
    // ignore storage errors
  }
}

function renderHistory() {
  try {
    const items = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
    historySection.classList.toggle('hidden', items.length === 0);
    historyList.innerHTML = items
      .map(
        (item) => `
        <div class="history-item">
          <span class="history-target">${item.type === 'url' ? '🔗' : '✉️'} ${escapeHtml(item.target)}</span>
          <span class="verdict-badge ${escapeHtml(item.level)}">${escapeHtml(item.verdict)} (${item.score})</span>
        </div>`
      )
      .join('');
  } catch {
    historySection.classList.add('hidden');
  }
}

clearHistoryBtn.addEventListener('click', () => {
  localStorage.removeItem(HISTORY_KEY);
  renderHistory();
});

copyReportBtn.addEventListener('click', async () => {
  if (!lastReport) return;
  const target = lastReport.type === 'url' ? lastReport.target.normalizedUrl : lastReport.target.email;
  const text = [
    `CyberReport Security Summary`,
    `Target: ${target}`,
    `Verdict: ${lastReport.verdict} (Risk Score: ${lastReport.score}/100)`,
    `Summary: ${lastReport.summary}`,
    ``,
    `Findings:`,
    ...lastReport.findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.title}: ${f.detail}`),
  ].join('\n');

  try {
    await navigator.clipboard.writeText(text);
    copyReportBtn.textContent = 'Copied!';
    setTimeout(() => {
      copyReportBtn.textContent = 'Copy Summary Report';
    }, 1800);
  } catch {
    copyReportBtn.textContent = 'Copy Failed';
  }
});

downloadJsonBtn.addEventListener('click', () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `cyberreport-${lastReport.type}-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

waToggleBtn.addEventListener('click', () => {
  waForm.classList.toggle('hidden');
  waStatus.classList.add('hidden');
});

function normalizeIndianNumber(raw) {
  let digits = String(raw || '').replace(/\D/g, '');
  if (digits.length === 11 && digits.startsWith('0')) {
    digits = digits.slice(1);
  }
  if (digits.length === 10) {
    digits = '91' + digits;
  }
  if (!/^91[6-9]\d{9}$/.test(digits)) {
    return null;
  }
  return digits;
}

waForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!lastReport) return;

  waStatus.classList.remove('hidden', 'ok', 'err');

  const formattedNumber = normalizeIndianNumber(waNumberInput.value);
  if (!formattedNumber) {
    waStatus.classList.add('err');
    waStatus.textContent = '❌ Please enter a valid 10-digit Indian mobile number.';
    return;
  }

  waStatus.textContent = 'Sending report to WhatsApp...';
  waSendBtn.disabled = true;

  try {
    const res = await fetch('/api/whatsapp/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: waNameInput.value,
        whatsappNumber: formattedNumber,
        report: lastReport,
      }),
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      throw new Error(data.message || 'Failed to send WhatsApp report');
    }
    waStatus.classList.add('ok');
    waStatus.textContent = `✅ ${data.message} (${data.recipient})`;
  } catch (err) {
    waStatus.classList.add('err');
    waStatus.textContent = `❌ ${err.message}`;
  } finally {
    waSendBtn.disabled = false;
  }
});

async function runScan(endpoint, payload) {
  hideError();
  setLoading(true);
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Analysis failed');
    }
    renderReport(data);
  } catch (err) {
    showError(err.message || 'Unable to reach CyberReport server.');
  } finally {
    setLoading(false);
  }
}

urlForm.addEventListener('submit', (e) => {
  e.preventDefault();
  runScan('/api/analyze/url', { url: urlInput.value });
});

emailForm.addEventListener('submit', (e) => {
  e.preventDefault();
  runScan('/api/analyze/email', {
    email: emailInput.value,
    content: emailContentInput.value,
  });
});

renderHistory();
