import { fetchJsonSafe } from './httpClient.js';

/**
 * Queries Google DNS-over-HTTPS (free, keyless) for a given record type.
 */
export async function queryDns(name, type = 'A') {
  const url = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const res = await fetchJsonSafe(url, {}, 5000);
  if (!res.ok || !res.data) {
    return { ok: false, records: [], error: res.error || 'DNS lookup failed' };
  }
  const answers = Array.isArray(res.data.Answer) ? res.data.Answer : [];
  return {
    ok: true,
    status: res.data.Status,
    records: answers.map((a) => ({
      name: a.name,
      type: a.type,
      ttl: a.TTL,
      data: typeof a.data === 'string' ? a.data.replace(/^"|"$/g, '') : String(a.data),
    })),
  };
}

/**
 * Queries RDAP (free ICANN/IANA registration data API) for domain age & registrar.
 */
export async function queryRdap(baseDomain) {
  const url = `https://rdap.org/domain/${encodeURIComponent(baseDomain)}`;
  const res = await fetchJsonSafe(url, { headers: { Accept: 'application/rdap+json, application/json' } }, 6000);
  if (!res.ok || !res.data) {
    return { available: false, source: 'rdap.org', error: res.error || 'RDAP unavailable' };
  }

  const data = res.data;
  const events = Array.isArray(data.events) ? data.events : [];
  const regEvent = events.find((e) => e.eventAction === 'registration');
  const expEvent = events.find((e) => e.eventAction === 'expiration');
  const chgEvent = events.find((e) => e.eventAction === 'last changed');

  let registrar = null;
  if (Array.isArray(data.entities)) {
    const regEntity = data.entities.find((e) => Array.isArray(e.roles) && e.roles.includes('registrar'));
    if (regEntity?.vcardArray?.[1]) {
      const fn = regEntity.vcardArray[1].find((item) => item[0] === 'fn');
      if (fn && fn[3]) registrar = fn[3];
    }
    if (!registrar && regEntity?.handle) registrar = regEntity.handle;
  }

  const createdAt = regEvent?.eventDate || null;
  let ageDays = null;
  if (createdAt) {
    const createdMs = Date.parse(createdAt);
    if (!Number.isNaN(createdMs)) {
      ageDays = Math.max(0, Math.floor((Date.now() - createdMs) / (1000 * 60 * 60 * 24)));
    }
  }

  return {
    available: true,
    source: 'rdap.org',
    domain: data.ldhName || baseDomain,
    registrar,
    createdAt,
    expiresAt: expEvent?.eventDate || null,
    lastChanged: chgEvent?.eventDate || null,
    ageDays,
    status: Array.isArray(data.status) ? data.status.slice(0, 4) : [],
  };
}

/**
 * Queries abuse.ch URLhaus free public API for URL and host threat intel.
 */
export async function queryUrlhaus(targetUrl, hostname) {
  const formUrl = new URLSearchParams({ url: targetUrl });
  const formHost = new URLSearchParams({ host: hostname });

  const [urlRes, hostRes] = await Promise.all([
    fetchJsonSafe('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formUrl.toString(),
    }, 5500),
    fetchJsonSafe('https://urlhaus-api.abuse.ch/v1/host/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formHost.toString(),
    }, 5500),
  ]);

  const urlHit = urlRes.ok && urlRes.data?.query_status === 'ok';
  const hostHit = hostRes.ok && hostRes.data?.query_status === 'ok';

  return {
    available: urlRes.ok || hostRes.ok,
    source: 'urlhaus-api.abuse.ch',
    urlMatched: urlHit,
    hostMatched: hostHit,
    threat: urlRes.data?.threat || null,
    urlStatus: urlRes.data?.url_status || null,
    hostUrlCount: hostHit ? (hostRes.data?.url_count ?? hostRes.data?.urls?.length ?? 0) : 0,
    tags: urlRes.data?.tags || [],
    reference: urlRes.data?.urlhaus_reference || hostRes.data?.urlhaus_reference || null,
    error: !urlRes.ok && !hostRes.ok ? (urlRes.error || hostRes.error) : null,
  };
}

/**
 * Queries crt.sh free Certificate Transparency logs for a domain.
 */
export async function queryCrtSh(baseDomain) {
  const url = `https://crt.sh/?q=${encodeURIComponent(baseDomain)}&output=json`;
  const res = await fetchJsonSafe(url, {}, 6500);
  if (!res.ok || !Array.isArray(res.data)) {
    return { available: false, source: 'crt.sh', count: 0, error: res.error || 'crt.sh unavailable' };
  }
  const latest = res.data[0] || null;
  return {
    available: true,
    source: 'crt.sh',
    count: res.data.length,
    latestIssuer: latest?.issuer_name || null,
    latestLoggedAt: latest?.entry_timestamp || null,
  };
}

/**
 * Queries Disify & EVA free email verification APIs.
 */
export async function queryFreeEmailApis(email) {
  const [disifyRes, evaRes] = await Promise.all([
    fetchJsonSafe(`https://www.disify.com/api/email/${encodeURIComponent(email)}`, {}, 5500),
    fetchJsonSafe(`https://api.eva.pingutil.com/email?email=${encodeURIComponent(email)}`, {}, 5500),
  ]);

  const disify = disifyRes.ok && disifyRes.data
    ? {
        available: true,
        format: disifyRes.data.format ?? null,
        disposable: disifyRes.data.disposable ?? null,
        dns: disifyRes.data.dns ?? null,
        whitelist: disifyRes.data.whitelist ?? null,
      }
    : { available: false, error: disifyRes.error };

  const evaData = evaRes.ok && evaRes.data?.data ? evaRes.data.data : null;
  const eva = evaData
    ? {
        available: true,
        validSyntax: evaData.valid_syntax ?? null,
        disposable: evaData.disposable ?? null,
        webmail: evaData.webmail ?? null,
        deliverable: evaData.deliverable ?? null,
        spam: evaData.spam ?? null,
      }
    : { available: false, error: evaRes.error };

  return { disify, eva };
}

/**
 * Queries urlscan.io free public Search API (keyless) + latest scan verdict.
 */
export async function queryUrlscan(hostname) {
  const searchUrl = `https://urlscan.io/api/v1/search/?q=domain:${encodeURIComponent(hostname)}&size=5`;
  const res = await fetchJsonSafe(searchUrl, {}, 6000);
  if (!res.ok || !res.data) {
    return { available: false, source: 'urlscan.io', total: 0, error: res.error || 'urlscan.io unavailable' };
  }

  const results = Array.isArray(res.data.results) ? res.data.results : [];
  const total = Number(res.data.total || 0);
  let malicious = false;
  let score = 0;
  let tags = [];
  let reportUrl = null;
  const sampleUrls = results.slice(0, 3).map((r) => r.task?.url || r.page?.url).filter(Boolean);

  const latestId = results[0]?._id;
  if (latestId) {
    reportUrl = `https://urlscan.io/result/${latestId}/`;
    const detailRes = await fetchJsonSafe(`https://urlscan.io/api/v1/result/${encodeURIComponent(latestId)}/`, {}, 5500);
    if (detailRes.ok && detailRes.data?.verdicts?.overall) {
      const ov = detailRes.data.verdicts.overall;
      malicious = Boolean(ov.malicious);
      score = Number(ov.score || 0);
      tags = Array.isArray(ov.tags) ? ov.tags : [];
    }
  }

  return {
    available: true,
    source: 'urlscan.io',
    total,
    malicious,
    score,
    tags,
    reportUrl,
    sampleUrls,
  };
}

/**
 * Queries AlienVault OTX free public API (keyless) for domain threat pulses.
 */
export async function queryAlienVaultOtx(hostname) {
  const url = `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(hostname)}/general`;
  const res = await fetchJsonSafe(url, {}, 5500);
  if (!res.ok || !res.data) {
    return { available: false, source: 'otx.alienvault.com', pulseCount: 0, error: res.error || 'OTX unavailable' };
  }
  const pulseCount = Number(res.data.pulse_info?.count || 0);
  const pulses = Array.isArray(res.data.pulse_info?.pulses)
    ? res.data.pulse_info.pulses.slice(0, 3).map((p) => p.name)
    : [];
  return {
    available: true,
    source: 'otx.alienvault.com',
    pulseCount,
    pulses,
  };
}

/**
 * Queries VirusTotal v3 URL API (requires VIRUSTOTAL_API_KEY env var).
 */
export async function queryVirusTotal(targetUrl) {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) {
    return { available: false, configured: false, source: 'virustotal.com' };
  }
  const urlId = Buffer.from(targetUrl).toString('base64url');
  const res = await fetchJsonSafe(
    `https://www.virustotal.com/api/v3/urls/${urlId}`,
    { headers: { 'x-apikey': apiKey } },
    6000
  );
  if (!res.ok || !res.data?.data?.attributes?.last_analysis_stats) {
    return { available: false, configured: true, source: 'virustotal.com', error: res.error || 'Not found in VT' };
  }
  const stats = res.data.data.attributes.last_analysis_stats;
  return {
    available: true,
    configured: true,
    source: 'virustotal.com',
    malicious: Number(stats.malicious || 0),
    suspicious: Number(stats.suspicious || 0),
    harmless: Number(stats.harmless || 0),
  };
}

/**
 * Queries Google Safe Browsing v4 API (requires GOOGLE_SAFE_BROWSING_API_KEY env var).
 */
export async function queryGoogleSafeBrowsing(targetUrl) {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!apiKey) {
    return { available: false, configured: false, source: 'safebrowsing.googleapis.com' };
  }
  const res = await fetchJsonSafe(
    `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'cyberreport', clientVersion: '1.0.0' },
        threatInfo: {
          threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url: targetUrl }],
        },
      }),
    },
    6000
  );
  if (!res.ok || !res.data) {
    return { available: false, configured: true, source: 'safebrowsing.googleapis.com', error: res.error };
  }
  const matches = Array.isArray(res.data.matches) ? res.data.matches : [];
  return {
    available: true,
    configured: true,
    source: 'safebrowsing.googleapis.com',
    flagged: matches.length > 0,
    threats: matches.map((m) => m.threatType),
  };
}

/**
 * Queries ip-api.com (free, keyless) for IP geolocation, ISP, ASN, and proxy/hosting flags.
 */
export async function queryIpGeo(ip) {
  if (!ip) return { available: false, source: 'ip-api.com' };
  const url = `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,isp,org,as,hosting,proxy`;
  const res = await fetchJsonSafe(url, {}, 5000);
  if (!res.ok || res.data?.status !== 'success') {
    return { available: false, source: 'ip-api.com', error: res.error || 'Geo lookup unavailable' };
  }
  return {
    available: true,
    source: 'ip-api.com',
    ip,
    country: res.data.country || null,
    countryCode: res.data.countryCode || null,
    region: res.data.regionName || null,
    city: res.data.city || null,
    isp: res.data.isp || null,
    org: res.data.org || null,
    asn: res.data.as || null,
    hosting: Boolean(res.data.hosting),
    proxy: Boolean(res.data.proxy),
  };
}

/**
 * Queries Shodan InternetDB (free, keyless) for open ports, hostnames, tags, and CVEs on an IP.
 */
export async function queryShodanInternetDb(ip) {
  if (!ip) return { available: false, source: 'internetdb.shodan.io' };
  const url = `https://internetdb.shodan.io/${encodeURIComponent(ip)}`;
  const res = await fetchJsonSafe(url, {}, 5000);
  if (!res.ok || !res.data) {
    return { available: false, source: 'internetdb.shodan.io', error: res.error || 'InternetDB unavailable' };
  }
  return {
    available: true,
    source: 'internetdb.shodan.io',
    ip,
    ports: Array.isArray(res.data.ports) ? res.data.ports : [],
    hostnames: Array.isArray(res.data.hostnames) ? res.data.hostnames.slice(0, 5) : [],
    tags: Array.isArray(res.data.tags) ? res.data.tags : [],
    vulns: Array.isArray(res.data.vulns) ? res.data.vulns.slice(0, 8) : [],
  };
}

/**
 * Queries Wayback Machine (free, keyless) to check if the domain has historical web snapshots.
 */
export async function queryWayback(domain) {
  if (!domain) return { available: false, source: 'archive.org' };
  const url = `https://archive.org/wayback/available?url=${encodeURIComponent(domain)}`;
  const res = await fetchJsonSafe(url, {}, 5000);
  if (!res.ok || !res.data) {
    return { available: false, source: 'archive.org', archived: false, error: res.error };
  }
  const snap = res.data.archived_snapshots?.closest || null;
  return {
    available: true,
    source: 'archive.org',
    archived: Boolean(snap?.available),
    timestamp: snap?.timestamp || null,
    snapshotUrl: snap?.url || null,
  };
}

/**
 * Queries PhishStats free public API (keyless) for known phishing URLs matching the hostname.
 */
export async function queryPhishStats(hostname) {
  if (!hostname) return { available: false, source: 'phishstats.info' };
  const url = `https://phishstats.info:2096/api/v1/_phishing?_where=(url,like,~${encodeURIComponent(hostname)}~)&_size=3`;
  const res = await fetchJsonSafe(url, {}, 5000);
  if (!res.ok || !Array.isArray(res.data)) {
    return { available: false, source: 'phishstats.info', hits: 0, error: res.error };
  }
  return {
    available: true,
    source: 'phishstats.info',
    hits: res.data.length,
    samples: res.data.slice(0, 2).map((item) => ({
      url: item.url,
      score: item.score,
      date: item.date,
    })),
  };
}
