import net from 'node:net';
import {
  HIGH_ABUSE_FREE_HOSTS,
  IP_LOGGER_DOMAINS,
  PHISHING_URL_KEYWORDS,
  SUSPICIOUS_TLDS,
  URL_SHORTENERS,
  detectBrandImpersonation,
  detectTrackingBotPattern,
  getBaseDomain,
  isEducationalDomain,
  isHighEntropySubdomain,
  scoreToVerdict,
} from './heuristics.js';
import {
  queryAlienVaultOtx,
  queryCrtSh,
  queryDns,
  queryGoogleSafeBrowsing,
  queryIpGeo,
  queryPhishStats,
  queryRdap,
  queryShodanInternetDb,
  queryUrlhaus,
  queryUrlscan,
  queryVirusTotal,
  queryWayback,
} from './freeApis.js';
import { assertPublicHost, inspectTlsCertificate, traceHttpRedirects } from './httpClient.js';

/**
 * Normalizes and validates a user-provided URL.
 */
export function normalizeUrlInput(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') {
    throw new Error('Please enter a website URL to scan.');
  }
  let trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Please enter a website URL to scan.');
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    trimmed = `https://${trimmed}`;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid URL format. Example: https://example.com');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS links are supported.');
  }
  if (!parsed.hostname || !parsed.hostname.includes('.')) {
    if (!net.isIP(parsed.hostname)) {
      throw new Error('Please provide a valid domain name (e.g., https://example.com).');
    }
  }
  return parsed;
}

/**
 * Performs full URL & website security analysis using heuristics + free APIs.
 */
export async function analyzeUrl(rawInput, options = {}) {
  const parsed = normalizeUrlInput(rawInput);
  const hostname = parsed.hostname.toLowerCase();
  const baseDomain = net.isIP(hostname) ? hostname : getBaseDomain(hostname);
  const tld = hostname.includes('.') ? hostname.split('.').pop() : '';

  const findings = [];
  let riskScore = 0;

  // 1. Structural & Heuristic Checks
  if (parsed.protocol === 'http:') {
    riskScore += 18;
    findings.push({
      severity: 'warning',
      category: 'Transport Security',
      title: 'Unencrypted HTTP link',
      detail: 'This link uses HTTP instead of HTTPS, meaning traffic is not encrypted and can be intercepted on campus or office Wi-Fi.',
    });
  } else {
    findings.push({
      severity: 'safe',
      category: 'Transport Security',
      title: 'Uses HTTPS protocol',
      detail: 'Connection scheme is encrypted HTTPS (note: phishing sites can also use HTTPS, so check domain & age below).',
    });
  }

  if (parsed.username || parsed.password || parsed.href.includes('@')) {
    riskScore += 30;
    findings.push({
      severity: 'danger',
      category: 'URL Structure',
      title: 'Contains "@" credential/obfuscation trick',
      detail: 'Attackers use "@" in URLs so everything before "@" is ignored by browsers, disguising the real destination host.',
    });
  }

  if (net.isIP(hostname)) {
    riskScore += 28;
    findings.push({
      severity: 'danger',
      category: 'URL Structure',
      title: 'Raw IP address used instead of domain',
      detail: 'Legitimate student portals and corporate apps rarely host login pages on raw IP addresses.',
    });
  }

  if (hostname.includes('xn--')) {
    riskScore += 25;
    findings.push({
      severity: 'danger',
      category: 'Domain Spoofing',
      title: 'Punycode / Internationalized domain detected',
      detail: 'Domains starting with "xn--" can represent lookalike Unicode characters (homograph attack).',
    });
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    riskScore += 16;
    findings.push({
      severity: 'warning',
      category: 'Domain Reputation',
      title: `High-risk top-level domain (.${tld})`,
      detail: `The .${tld} TLD is frequently abused for disposable phishing and scam sites.`,
    });
  }

  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(baseDomain)) {
    riskScore += 15;
    findings.push({
      severity: 'warning',
      category: 'Obfuscation',
      title: 'URL shortener detected',
      detail: 'Shortened links hide the true destination. Check the final redirect destination below before clicking.',
    });
  }

  if (IP_LOGGER_DOMAINS.has(hostname) || IP_LOGGER_DOMAINS.has(baseDomain)) {
    riskScore += 55;
    findings.push({
      severity: 'danger',
      category: 'IP & Device Grabber',
      title: `Known IP logger / tracking domain (${baseDomain})`,
      detail: 'This domain is known for silently logging visitor IP addresses, device info, and location.',
    });
  }

  const isSharedFreeHost = HIGH_ABUSE_FREE_HOSTS.has(baseDomain) && hostname !== baseDomain;
  if (isSharedFreeHost) {
    riskScore += 24;
    findings.push({
      severity: 'warning',
      category: 'Hosting Reputation',
      title: `Hosted on high-abuse free subdomain (${baseDomain})`,
      detail: `Anyone can spin up anonymous phishing or bot-logger pages on "${baseDomain}". Do not trust it just because the parent domain is old or uses HTTPS.`,
    });
  }

  const botPattern = detectTrackingBotPattern(parsed);
  if (botPattern.matched) {
    riskScore += isSharedFreeHost ? 40 : 28;
    findings.push({
      severity: 'danger',
      category: 'Bot / Tracker Pattern',
      title: 'Suspicious Telegram bot / IP-grabber URL structure',
      detail: botPattern.reason,
    });
  }

  if (isHighEntropySubdomain(hostname, baseDomain)) {
    riskScore += 12;
    findings.push({
      severity: 'warning',
      category: 'URL Structure',
      title: 'Random / high-entropy subdomain name',
      detail: 'The subdomain appears randomly generated, which is common in disposable phishing and bot-hosting links.',
    });
  }

  const subdomainCount = hostname.split('.').length - baseDomain.split('.').length;
  if (subdomainCount >= 3) {
    riskScore += 14;
    findings.push({
      severity: 'warning',
      category: 'URL Structure',
      title: `Excessive subdomains (${subdomainCount})`,
      detail: 'Deeply nested subdomains are often used to mimic trusted brands on attacker-controlled domains.',
    });
  }

  if (parsed.href.length > 120) {
    riskScore += 8;
    findings.push({
      severity: 'info',
      category: 'URL Structure',
      title: 'Unusually long URL',
      detail: `URL is ${parsed.href.length} characters long, which can obscure redirect parameters or tracking tokens.`,
    });
  }

  const impersonation = detectBrandImpersonation(hostname);
  if (impersonation) {
    riskScore += 35;
    findings.push({
      severity: 'danger',
      category: 'Brand Impersonation',
      title: `Possible ${impersonation.brand} lookalike`,
      detail: impersonation.reason,
    });
  }

  const fullPathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedKeywords = PHISHING_URL_KEYWORDS.filter((kw) => fullPathAndQuery.includes(kw) || hostname.includes(kw));
  if (matchedKeywords.length >= 2) {
    riskScore += 15;
    findings.push({
      severity: 'warning',
      category: 'Phishing Keywords',
      title: `Sensitive action keywords in URL (${matchedKeywords.slice(0, 4).join(', ')})`,
      detail: 'Combining login/verification/scholarship/payroll keywords with an unverified domain is a common phishing pattern.',
    });
  }

  if (isEducationalDomain(baseDomain)) {
    riskScore = Math.max(0, riskScore - 8);
    findings.push({
      severity: 'safe',
      category: 'Institutional Domain',
      title: 'Educational domain extension',
      detail: `Domain "${baseDomain}" uses an academic/educational TLD, which requires institutional verification.`,
    });
  }

  // 2. Live Free API & Network Checks (unless skipped in offline unit tests)
  let dnsA = { ok: false, records: [] };
  let dnsNs = { ok: false, records: [] };
  let rdap = { available: false, source: 'rdap.org' };
  let urlhaus = { available: false, source: 'urlhaus-api.abuse.ch' };
  let urlscan = { available: false, source: 'urlscan.io' };
  let otx = { available: false, source: 'otx.alienvault.com' };
  let phishstats = { available: false, source: 'phishstats.info' };
  let wayback = { available: false, source: 'archive.org' };
  let ipGeo = { available: false, source: 'ip-api.com' };
  let shodan = { available: false, source: 'internetdb.shodan.io' };
  let virustotal = { available: false, configured: false, source: 'virustotal.com' };
  let safeBrowsing = { available: false, configured: false, source: 'safebrowsing.googleapis.com' };
  let crtsh = { available: false, source: 'crt.sh' };
  let tlsInfo = { available: false };
  let httpTrace = { chain: [], finalUrl: parsed.toString(), redirectCount: 0, pageTitle: null, pageSignals: [], securityHeaders: {} };
  let publicHostError = null;
  let resolvedIps = [];

  if (!options.skipNetwork) {
    try {
      resolvedIps = await assertPublicHost(hostname);
    } catch (err) {
      publicHostError = err.message;
    }

    if (publicHostError) {
      throw new Error(publicHostError);
    }

    const primaryIp = net.isIP(hostname) ? hostname : resolvedIps[0];

    const [
      dnsRes,
      nsRes,
      rdapRes,
      urlhausRes,
      urlscanRes,
      otxRes,
      phishRes,
      waybackRes,
      geoRes,
      shodanRes,
      vtRes,
      gsbRes,
      crtRes,
      tlsRes,
      traceRes,
    ] = await Promise.all([
      queryDns(hostname, 'A'),
      net.isIP(hostname) ? Promise.resolve({ ok: false, records: [] }) : queryDns(baseDomain, 'NS'),
      net.isIP(hostname) ? Promise.resolve({ available: false, source: 'rdap.org', error: 'IP address' }) : queryRdap(baseDomain),
      queryUrlhaus(parsed.toString(), hostname),
      net.isIP(hostname) ? Promise.resolve({ available: false, source: 'urlscan.io', error: 'IP address' }) : queryUrlscan(hostname),
      net.isIP(hostname) ? Promise.resolve({ available: false, source: 'otx.alienvault.com', error: 'IP address' }) : queryAlienVaultOtx(hostname),
      net.isIP(hostname) ? Promise.resolve({ available: false, source: 'phishstats.info', error: 'IP address' }) : queryPhishStats(hostname),
      net.isIP(hostname) ? Promise.resolve({ available: false, source: 'archive.org', error: 'IP address' }) : queryWayback(hostname),
      queryIpGeo(primaryIp),
      queryShodanInternetDb(primaryIp),
      queryVirusTotal(parsed.toString()),
      queryGoogleSafeBrowsing(parsed.toString()),
      net.isIP(hostname) ? Promise.resolve({ available: false, source: 'crt.sh', error: 'IP address' }) : queryCrtSh(baseDomain),
      parsed.protocol === 'https:' ? inspectTlsCertificate(hostname, Number(parsed.port) || 443) : Promise.resolve({ available: false, error: 'HTTP link' }),
      traceHttpRedirects(parsed.toString()),
    ]);

    dnsA = dnsRes;
    dnsNs = nsRes;
    rdap = rdapRes;
    urlhaus = urlhausRes;
    urlscan = urlscanRes;
    otx = otxRes;
    phishstats = phishRes;
    wayback = waybackRes;
    ipGeo = geoRes;
    shodan = shodanRes;
    virustotal = vtRes;
    safeBrowsing = gsbRes;
    crtsh = crtRes;
    tlsInfo = tlsRes;
    httpTrace = traceRes;

    // Evaluate PhishStats
    if (phishstats.available && phishstats.hits > 0) {
      riskScore += 50;
      findings.push({
        severity: 'danger',
        category: 'Threat Intelligence (PhishStats)',
        title: `Matched ${phishstats.hits} phishing report(s) on PhishStats`,
        detail: `PhishStats database contains recent phishing reports for "${hostname}".`,
      });
    }

    // Evaluate Wayback Machine history
    if (wayback.available) {
      if (wayback.archived) {
        findings.push({
          severity: 'safe',
          category: 'Web History (Wayback)',
          title: 'Has historical archive snapshots',
          detail: `Wayback Machine has archived snapshots for this host (latest: ${wayback.timestamp?.slice(0, 8) || 'available'}).`,
        });
      } else if (!isEducationalDomain(baseDomain)) {
        riskScore += 8;
        findings.push({
          severity: 'info',
          category: 'Web History (Wayback)',
          title: 'No Wayback Machine web history',
          detail: 'This specific host has no archived snapshots on archive.org (common for new or disposable sites).',
        });
      }
    }

    // Evaluate Shodan InternetDB CVEs / Tags
    if (shodan.available && shodan.vulns.length > 0) {
      findings.push({
        severity: 'info',
        category: 'Server Infrastructure (Shodan)',
        title: `Host IP has ${shodan.vulns.length} known CVE(s) & ${shodan.ports.length} open port(s)`,
        detail: `Open ports: ${shodan.ports.join(', ') || 'none'}. Sample CVEs: ${shodan.vulns.slice(0, 3).join(', ')}.`,
      });
    }

    // Evaluate urlscan.io
    if (urlscan.available) {
      if (urlscan.malicious || urlscan.score >= 50) {
        riskScore += 45;
        findings.push({
          severity: 'danger',
          category: 'Threat Intelligence (urlscan.io)',
          title: `Flagged as malicious on urlscan.io (score: ${urlscan.score})`,
          detail: `Community scans on urlscan.io marked this domain malicious.${urlscan.tags.length ? ` Tags: ${urlscan.tags.join(', ')}.` : ''}`,
        });
      } else if (urlscan.total > 0 && isSharedFreeHost) {
        riskScore += 14;
        findings.push({
          severity: 'warning',
          category: 'Threat Intelligence (urlscan.io)',
          title: `${urlscan.total} scan(s) found on urlscan.io for this free subdomain`,
          detail: `Previously scanned URLs include: ${urlscan.sampleUrls.slice(0, 2).join(', ') || hostname}.`,
        });
      } else if (urlscan.total > 0) {
        findings.push({
          severity: 'info',
          category: 'Threat Intelligence (urlscan.io)',
          title: `${urlscan.total} historical scan(s) on urlscan.io`,
          detail: 'No malicious verdict recorded in the latest urlscan.io scan.',
        });
      }
    }

    // Evaluate AlienVault OTX
    if (otx.available && otx.pulseCount > 0) {
      riskScore += Math.min(40, 15 + otx.pulseCount * 5);
      findings.push({
        severity: 'danger',
        category: 'Threat Intelligence (AlienVault OTX)',
        title: `Mentioned in ${otx.pulseCount} threat pulse(s)`,
        detail: otx.pulses.length ? `Pulses: ${otx.pulses.join(', ')}` : 'Reported in community threat intelligence feeds.',
      });
    }

    // Evaluate VirusTotal (if API key configured)
    if (virustotal.available) {
      if (virustotal.malicious > 0 || virustotal.suspicious > 0) {
        riskScore += Math.min(55, virustotal.malicious * 12 + virustotal.suspicious * 6);
        findings.push({
          severity: 'danger',
          category: 'Threat Intelligence (VirusTotal)',
          title: `Flagged by ${virustotal.malicious} security vendor(s) on VirusTotal`,
          detail: `Malicious: ${virustotal.malicious}, Suspicious: ${virustotal.suspicious}, Harmless: ${virustotal.harmless}.`,
        });
      } else {
        findings.push({
          severity: 'safe',
          category: 'Threat Intelligence (VirusTotal)',
          title: 'Clean on VirusTotal',
          detail: `${virustotal.harmless} vendors marked harmless.`,
        });
      }
    }

    // Evaluate Google Safe Browsing (if API key configured)
    if (safeBrowsing.available) {
      if (safeBrowsing.flagged) {
        riskScore += 60;
        findings.push({
          severity: 'danger',
          category: 'Threat Intelligence (Google Safe Browsing)',
          title: 'Flagged by Google Safe Browsing',
          detail: `Threat types: ${safeBrowsing.threats.join(', ')}.`,
        });
      } else {
        findings.push({
          severity: 'safe',
          category: 'Threat Intelligence (Google Safe Browsing)',
          title: 'No matches in Google Safe Browsing',
          detail: 'Not listed for social engineering or malware.',
        });
      }
    }

    // Evaluate URLhaus threat intel
    if (urlhaus.urlMatched || urlhaus.hostMatched) {
      riskScore += 55;
      findings.push({
        severity: 'danger',
        category: 'Threat Intelligence (URLhaus)',
        title: 'Flagged in abuse.ch URLhaus database',
        detail: urlhaus.urlMatched
          ? `Exact URL is listed as ${urlhaus.threat || 'malicious'} (status: ${urlhaus.urlStatus || 'known'}).`
          : `Host has ${urlhaus.hostUrlCount} malicious/phishing URLs reported in URLhaus.`,
      });
    } else if (urlhaus.available) {
      findings.push({
        severity: 'safe',
        category: 'Threat Intelligence (URLhaus)',
        title: 'Not listed in URLhaus malware/phishing feed',
        detail: 'No active reports found for this URL or host in abuse.ch URLhaus.',
      });
    }

    // Evaluate RDAP domain age
    if (rdap.available && rdap.ageDays !== null) {
      if (isSharedFreeHost) {
        findings.push({
          severity: 'info',
          category: 'Domain Age (RDAP)',
          title: `Parent host "${baseDomain}" is ${Math.floor(rdap.ageDays / 365)}y old (shared hosting)`,
          detail: 'RDAP age applies to the shared hosting provider, not this specific user-created subdomain.',
        });
      } else if (rdap.ageDays < 30) {
        riskScore += 28;
        findings.push({
          severity: 'danger',
          category: 'Domain Age (RDAP)',
          title: `Newly registered domain (${rdap.ageDays} days old)`,
          detail: 'Phishing campaigns heavily rely on domains registered within the last 30 days.',
        });
      } else if (rdap.ageDays < 180) {
        riskScore += 12;
        findings.push({
          severity: 'warning',
          category: 'Domain Age (RDAP)',
          title: `Relatively young domain (${rdap.ageDays} days old)`,
          detail: 'Domain is less than 6 months old. Verify who operates it before entering credentials.',
        });
      } else {
        findings.push({
          severity: 'safe',
          category: 'Domain Age (RDAP)',
          title: `Established domain (${Math.floor(rdap.ageDays / 365)}y ${rdap.ageDays % 365}d old)`,
          detail: `Registered on ${rdap.createdAt?.slice(0, 10) || 'unknown'}${rdap.registrar ? ` via ${rdap.registrar}` : ''}.`,
        });
      }
    }

    // Evaluate Live Page Script / HTML Behavioral Signals
    if (Array.isArray(httpTrace.pageSignals) && httpTrace.pageSignals.length > 0) {
      for (const sig of httpTrace.pageSignals) {
        riskScore += sig.weight;
        findings.push({
          severity: sig.weight >= 20 ? 'danger' : 'warning',
          category: 'Page Behavior / Script Inspector',
          title: sig.label,
          detail: 'Detected inside the live webpage HTML/JavaScript—common in IP, device, battery, camera, or credential grabbers.',
        });
      }
    }

    // Evaluate TLS certificate
    if (tlsInfo.available) {
      if (tlsInfo.expired) {
        riskScore += 25;
        findings.push({
          severity: 'danger',
          category: 'SSL/TLS Certificate',
          title: 'Expired SSL certificate',
          detail: 'The site’s SSL certificate has expired, which browsers flag as unsafe.',
        });
      } else if (!tlsInfo.authorized) {
        riskScore += 22;
        findings.push({
          severity: 'danger',
          category: 'SSL/TLS Certificate',
          title: 'Untrusted or mismatched SSL certificate',
          detail: `Certificate validation failed (${tlsInfo.authorizationError || 'untrusted issuer'}).`,
        });
      } else {
        findings.push({
          severity: 'safe',
          category: 'SSL/TLS Certificate',
          title: `Valid SSL certificate (${tlsInfo.issuer || 'Trusted CA'})`,
          detail: `Valid for ${tlsInfo.daysRemaining ?? '?'} more days.`,
        });
      }
    }

    // Evaluate HTTP Redirects
    if (httpTrace.redirectCount > 0) {
      try {
        const finalHost = new URL(httpTrace.finalUrl).hostname.toLowerCase();
        if (getBaseDomain(finalHost) !== baseDomain) {
          riskScore += 15;
          findings.push({
            severity: 'warning',
            category: 'Redirect Analysis',
            title: `Redirects to a different domain (${finalHost})`,
            detail: `Link redirected ${httpTrace.redirectCount} time(s) to ${httpTrace.finalUrl}.`,
          });
        }
      } catch {
        // ignore invalid finalUrl
      }
    }
  }

  const verdictInfo = scoreToVerdict(riskScore);

  const recommendations = verdictInfo.level === 'danger'
    ? [
        'Do NOT enter passwords, student IDs, or company credentials on this site.',
        'Report this link to your university IT helpdesk or company security (SOC) team.',
        'If you already clicked and signed in, change your password immediately and enable MFA.',
      ]
    : verdictInfo.level === 'warning'
      ? [
          'Navigate to the official website manually instead of using this link.',
          'Double-check the domain spelling and sender identity before submitting any form.',
          'Companies: block or sandbox unverified newly registered domains.',
        ]
      : [
          'Technical checks look clean, but always verify the page matches the official service you expect.',
          'Never share one-time passcodes (OTP) or MFA approvals with anyone.',
        ];

  return {
    type: 'url',
    target: {
      input: rawInput.trim(),
      normalizedUrl: parsed.toString(),
      hostname,
      baseDomain,
      protocol: parsed.protocol.replace(':', ''),
    },
    ...verdictInfo,
    findings,
    recommendations,
    intelligence: {
      dns: {
        resolvedIps: dnsA.records.length ? dnsA.records.map((r) => r.data) : resolvedIps,
        nameservers: dnsNs.records.map((r) => r.data),
      },
      rdap,
      ipGeo,
      shodan,
      wayback,
      phishstats,
      urlhaus,
      urlscan,
      otx,
      virustotal,
      safeBrowsing,
      crtsh,
      tls: tlsInfo,
      httpTrace,
    },
    sources: [
      { name: 'urlscan.io', status: urlscan.available ? 'live' : 'unavailable' },
      { name: 'AlienVault OTX', status: otx.available ? 'live' : 'unavailable' },
      { name: 'PhishStats', status: phishstats.available ? 'live' : 'unavailable' },
      { name: 'Shodan InternetDB', status: shodan.available ? 'live' : 'unavailable' },
      { name: 'ip-api.com Geo/ASN', status: ipGeo.available ? 'live' : 'unavailable' },
      { name: 'Wayback Machine', status: wayback.available ? 'live' : 'unavailable' },
      { name: 'Google DNS-over-HTTPS', status: dnsA.ok ? 'live' : 'unavailable' },
      { name: 'ICANN RDAP', status: rdap.available ? 'live' : 'unavailable' },
      { name: 'abuse.ch URLhaus', status: urlhaus.available ? 'live' : 'unavailable' },
      { name: 'crt.sh Cert Logs', status: crtsh.available ? 'live' : 'unavailable' },
      { name: 'Live TLS & Script Inspector', status: tlsInfo.available || httpTrace.chain.length > 0 ? 'live' : 'unavailable' },
      ...(virustotal.configured ? [{ name: 'VirusTotal API', status: virustotal.available ? 'live' : 'unavailable' }] : []),
      ...(safeBrowsing.configured ? [{ name: 'Google Safe Browsing', status: safeBrowsing.available ? 'live' : 'unavailable' }] : []),
    ],
    scannedAt: new Date().toISOString(),
  };
}
