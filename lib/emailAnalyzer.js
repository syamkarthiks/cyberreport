import {
  DISPOSABLE_EMAIL_DOMAINS,
  FREE_WEBMAIL_DOMAINS,
  PHISHING_TEXT_PATTERNS,
  detectBrandImpersonation,
  extractUrlsFromText,
  getBaseDomain,
  isEducationalDomain,
  scoreToVerdict,
} from './heuristics.js';
import { queryDns, queryFreeEmailApis, queryRdap } from './freeApis.js';

const EMAIL_REGEX = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+$/;

/**
 * Validates and parses an email address.
 */
export function parseEmailInput(rawEmail) {
  if (!rawEmail || typeof rawEmail !== 'string') {
    throw new Error('Please enter an email address to analyze.');
  }
  const trimmed = rawEmail.trim().toLowerCase();
  if (!EMAIL_REGEX.test(trimmed)) {
    throw new Error('Invalid email address format. Example: support@company.com');
  }
  const [localPart, domain] = trimmed.split('@');
  return {
    email: trimmed,
    localPart,
    domain,
    baseDomain: getBaseDomain(domain),
  };
}

/**
 * Performs comprehensive email & optional email-content phishing analysis.
 */
export async function analyzeEmail(rawEmail, emailContent = '', options = {}) {
  const parsed = parseEmailInput(rawEmail);
  const { email, localPart, domain, baseDomain } = parsed;

  const findings = [];
  let riskScore = 0;

  // 1. Domain & Local-Part Heuristics
  if (DISPOSABLE_EMAIL_DOMAINS.has(domain) || DISPOSABLE_EMAIL_DOMAINS.has(baseDomain)) {
    riskScore += 42;
    findings.push({
      severity: 'danger',
      category: 'Disposable Email',
      title: 'Known temporary / disposable email provider',
      detail: `Domain "${domain}" is used for throwaway inboxes—legitimate companies and universities do not use disposable emails.`,
    });
  }

  const isFreeWebmail = FREE_WEBMAIL_DOMAINS.has(domain) || FREE_WEBMAIL_DOMAINS.has(baseDomain);
  if (isFreeWebmail) {
    riskScore += 10;
    findings.push({
      severity: 'info',
      category: 'Sender Type',
      title: `Free webmail provider (${domain})`,
      detail: 'Anyone can register a free webmail address. Be cautious if the sender claims to be a bank, HR department, or university admin.',
    });
  }

  if (isEducationalDomain(baseDomain)) {
    riskScore = Math.max(0, riskScore - 5);
    findings.push({
      severity: 'safe',
      category: 'Institutional Domain',
      title: 'Academic / Educational email domain',
      detail: `Domain "${baseDomain}" is an educational domain. Still verify SPF/DMARC below to rule out spoofing.`,
    });
  }

  const impersonation = detectBrandImpersonation(domain);
  if (impersonation) {
    riskScore += 38;
    findings.push({
      severity: 'danger',
      category: 'Brand Impersonation',
      title: `Possible ${impersonation.brand} lookalike domain`,
      detail: impersonation.reason,
    });
  }

  if (/\d{4,}/.test(localPart)) {
    riskScore += 8;
    findings.push({
      severity: 'info',
      category: 'Address Pattern',
      title: 'Auto-generated numeric pattern in username',
      detail: 'Email usernames with many trailing digits are common in bulk-created spam/phishing accounts.',
    });
  }

  // 2. Optional Email Subject/Body & Embedded Link Analysis
  const trimmedContent = typeof emailContent === 'string' ? emailContent.trim() : '';
  const embeddedUrls = extractUrlsFromText(trimmedContent);
  const contentSignals = [];

  if (trimmedContent) {
    for (const pattern of PHISHING_TEXT_PATTERNS) {
      if (pattern.regex.test(trimmedContent)) {
        riskScore += pattern.weight;
        contentSignals.push(pattern.label);
        findings.push({
          severity: pattern.weight >= 16 ? 'danger' : 'warning',
          category: 'Email Content Analysis',
          title: pattern.label,
          detail: 'Detected social-engineering phrasing commonly used in student/corporate phishing emails.',
        });
      }
    }

    if (embeddedUrls.length > 0) {
      const mismatchedHosts = [];
      for (const u of embeddedUrls) {
        try {
          const uHost = new URL(u).hostname.toLowerCase();
          if (getBaseDomain(uHost) !== baseDomain && !isFreeWebmail) {
            mismatchedHosts.push(uHost);
          }
        } catch {
          // ignore
        }
      }
      if (mismatchedHosts.length > 0) {
        riskScore += 14;
        findings.push({
          severity: 'warning',
          category: 'Embedded Links',
          title: `Links point to external domain(s): ${mismatchedHosts.slice(0, 3).join(', ')}`,
          detail: 'The links inside the email do not match the sender’s domain. Scan those links in the Website Scanner tab.',
        });
      }
    }
  }

  // 3. Live Free API & DNS Authentication Checks (MX, SPF, DMARC, RDAP, Disify, EVA)
  let mxRes = { ok: false, records: [] };
  let txtRes = { ok: false, records: [] };
  let dmarcRes = { ok: false, records: [] };
  let rdap = { available: false, source: 'rdap.org' };
  let emailApis = { disify: { available: false }, eva: { available: false } };

  if (!options.skipNetwork) {
    const [mx, txt, dmarc, rdapData, apiData] = await Promise.all([
      queryDns(domain, 'MX'),
      queryDns(domain, 'TXT'),
      queryDns(`_dmarc.${baseDomain}`, 'TXT'),
      queryRdap(baseDomain),
      queryFreeEmailApis(email),
    ]);

    mxRes = mx;
    txtRes = txt;
    dmarcRes = dmarc;
    rdap = rdapData;
    emailApis = apiData;

    // MX Check
    if (mxRes.ok && mxRes.records.length === 0) {
      riskScore += 32;
      findings.push({
        severity: 'danger',
        category: 'DNS Mail Routing (MX)',
        title: 'No MX mail servers configured',
        detail: `Domain "${domain}" has no MX records, meaning it cannot legitimately receive replies—a major spoofing red flag.`,
      });
    } else if (mxRes.ok && mxRes.records.length > 0) {
      findings.push({
        severity: 'safe',
        category: 'DNS Mail Routing (MX)',
        title: `${mxRes.records.length} MX mail server(s) found`,
        detail: `Primary MX: ${mxRes.records[0].data}`,
      });
    }

    // SPF Check
    const spfRecord = txtRes.records.find((r) => r.data.toLowerCase().includes('v=spf1'));
    if (txtRes.ok && !spfRecord) {
      riskScore += 14;
      findings.push({
        severity: 'warning',
        category: 'Email Authentication (SPF)',
        title: 'Missing SPF record',
        detail: 'Without an SPF record, attackers can more easily forge emails pretending to come from this domain.',
      });
    } else if (spfRecord) {
      findings.push({
        severity: 'safe',
        category: 'Email Authentication (SPF)',
        title: 'SPF record configured',
        detail: spfRecord.data,
      });
    }

    // DMARC Check
    const dmarcRecord = dmarcRes.records.find((r) => r.data.toLowerCase().includes('v=dmarc1'));
    if (dmarcRes.ok && !dmarcRecord) {
      riskScore += 12;
      findings.push({
        severity: 'warning',
        category: 'Email Authentication (DMARC)',
        title: 'Missing DMARC policy',
        detail: 'No DMARC record found at _dmarc.' + baseDomain + '. Domains without DMARC are more vulnerable to spoofing.',
      });
    } else if (dmarcRecord) {
      findings.push({
        severity: 'safe',
        category: 'Email Authentication (DMARC)',
        title: 'DMARC policy active',
        detail: dmarcRecord.data,
      });
    }

    // RDAP Domain Age
    if (rdap.available && rdap.ageDays !== null) {
      if (rdap.ageDays < 30) {
        riskScore += 25;
        findings.push({
          severity: 'danger',
          category: 'Domain Age (RDAP)',
          title: `Newly registered sender domain (${rdap.ageDays} days old)`,
          detail: 'Domains created within the last 30 days are frequently used for targeted phishing.',
        });
      } else {
        findings.push({
          severity: 'safe',
          category: 'Domain Age (RDAP)',
          title: `Domain age: ${Math.floor(rdap.ageDays / 365)}y ${rdap.ageDays % 365}d`,
          detail: `Registered ${rdap.createdAt?.slice(0, 10) || 'unknown'}${rdap.registrar ? ` via ${rdap.registrar}` : ''}.`,
        });
      }
    }

    // Disify / EVA API results
    if (emailApis.disify.available && emailApis.disify.disposable === true) {
      riskScore += 35;
      findings.push({
        severity: 'danger',
        category: 'Free API (Disify)',
        title: 'Flagged as disposable email by Disify API',
        detail: 'Disify identifies this domain as a temporary/disposable email service.',
      });
    }
    if (emailApis.eva.available) {
      if (emailApis.eva.disposable === true) {
        riskScore += 30;
        findings.push({
          severity: 'danger',
          category: 'Free API (EVA)',
          title: 'Flagged as disposable by EVA API',
          detail: 'EVA email intelligence marks this address as disposable.',
        });
      }
      if (emailApis.eva.spam === true) {
        riskScore += 25;
        findings.push({
          severity: 'danger',
          category: 'Free API (EVA)',
          title: 'Spam risk flagged by EVA API',
          detail: 'EVA reports spam-associated signals for this email/domain.',
        });
      }
    }
  }

  const verdictInfo = scoreToVerdict(riskScore);

  const recommendations = verdictInfo.level === 'danger'
    ? [
        'Do NOT reply, click links, or download attachments from this sender.',
        'Verify any request (e.g., fee payment, password reset, invoice) by contacting the organization via their official website.',
        'Report the email as phishing in Gmail/Outlook and notify your IT or campus security team.',
      ]
    : verdictInfo.level === 'warning'
      ? [
          'Check the sender’s full email address carefully—display names can be faked.',
          'If the email contains links, scan them in the Website Scanner tab before clicking.',
          'Confirm unexpected requests via a separate channel (phone or official portal).',
        ]
      : [
          'Domain authentication and reputation look healthy.',
          'Still stay alert for compromised accounts—never share OTPs or passwords via email.',
        ];

  return {
    type: 'email',
    target: {
      email,
      localPart,
      domain,
      baseDomain,
      isFreeWebmail,
    },
    ...verdictInfo,
    findings,
    recommendations,
    intelligence: {
      mxRecords: mxRes.records.map((r) => r.data),
      spf: txtRes.records.find((r) => r.data.toLowerCase().includes('v=spf1'))?.data || null,
      dmarc: dmarcRes.records.find((r) => r.data.toLowerCase().includes('v=dmarc1'))?.data || null,
      rdap,
      disify: emailApis.disify,
      eva: emailApis.eva,
      embeddedUrls,
      contentSignals,
    },
    sources: [
      { name: 'Google DNS-over-HTTPS (MX/SPF/DMARC)', status: mxRes.ok ? 'live' : 'unavailable' },
      { name: 'ICANN RDAP', status: rdap.available ? 'live' : 'unavailable' },
      { name: 'Disify Email API', status: emailApis.disify.available ? 'live' : 'unavailable' },
      { name: 'EVA Email API', status: emailApis.eva.available ? 'live' : 'unavailable' },
    ],
    scannedAt: new Date().toISOString(),
  };
}
