export const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'zip', 'mov',
  'icu', 'buzz', 'work', 'loan', 'country', 'stream', 'download', 'racing',
  'win', 'bid', 'party', 'review', 'trade', 'date', 'faith', 'men',
]);

export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 'tiny.cc', 'lnkd.in',
]);

export const HIGH_ABUSE_FREE_HOSTS = new Set([
  'serv00.net', '000webhostapp.com', 'ngrok.io', 'ngrok-free.app',
  'trycloudflare.com', 'serveo.net', 'loca.lt', 'glitch.me', 'replit.dev',
  'weebly.com', 'wixsite.com', 'blogspot.com', 'duckdns.org', 'ddns.net',
]);

export const IP_LOGGER_DOMAINS = new Set([
  'grabify.link', 'iplogger.org', 'iplogger.com', '2no.co', 'yip.su',
  'blasze.com', 'ps3cfw.com', 'ezstat.ru', 'lovebird.guru', 'trulove.guru',
]);

export const DISPOSABLE_EMAIL_DOMAINS = new Set([
  'mailinator.com', 'guerrillamail.com', 'temp-mail.org', 'tempmail.com',
  '10minutemail.com', 'yopmail.com', 'throwawaymail.com', 'trashmail.com',
  'getnada.com', 'sharklasers.com', 'maildrop.cc', 'fakeinbox.com',
  'dispostable.com', 'mohmal.com', 'mintemail.com', 'mytemp.email',
]);

export const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'live.com',
  'icloud.com', 'aol.com', 'proton.me', 'protonmail.com', 'zoho.com',
  'gmx.com', 'yandex.com', 'mail.com',
]);

export const PROTECTED_BRANDS = [
  'google.com', 'microsoft.com', 'office.com', 'apple.com', 'paypal.com',
  'amazon.com', 'netflix.com', 'linkedin.com', 'github.com', 'zoom.us',
  'dropbox.com', 'adobe.com', 'instagram.com', 'facebook.com', 'chase.com',
  'bankofamerica.com', 'wellsfargo.com', 'coursera.org', 'canvas.instructure.com',
  'slack.com', 'docusign.com', 'stripe.com', 'cloudflare.com',
];

export const PHISHING_URL_KEYWORDS = [
  'login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm',
  'banking', 'wallet', 'password', 'credential', 'webscr', 'suspend',
  'unlock', 'scholarship', 'internship', 'tuition', 'payroll', 'invoice',
  'docusign', 'sso', 'auth', 'recover',
];

export const PHISHING_TEXT_PATTERNS = [
  { regex: /\b(urgent|immediately|action required|within 24 hours|account suspended|deactivated)\b/i, label: 'High-urgency pressure language', weight: 16 },
  { regex: /\b(verify your account|confirm your identity|update your password|reset your password|unusual sign-in)\b/i, label: 'Credential harvesting prompt', weight: 18 },
  { regex: /\b(wire transfer|gift card|bank details|routing number|crypto wallet|upi|processing fee)\b/i, label: 'Financial / payment lure', weight: 20 },
  { regex: /\b(scholarship award|guaranteed internship|stipend|campus job|tuition refund|fellowship fee)\b/i, label: 'Student-targeted scholarship/internship lure', weight: 14 },
  { regex: /\b(invoice attached|overdue invoice|payroll update|hr policy|ceo|confidential)\b/i, label: 'Corporate / BEC impersonation language', weight: 15 },
  { regex: /\b(click here|login below|tap the link|download attachment)\b/i, label: 'Call-to-action phishing cue', weight: 8 },
];

/**
 * Computes Levenshtein edit distance between two strings.
 */
export function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
}

/**
 * Normalizes common homoglyph substitutions (e.g. 0->o, 1->l, rn->m).
 */
function normalizeLookalike(str) {
  return str
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

/**
 * Extracts registrable-like base domain (last two labels, or 3 for common ccTLD second-level domains).
 */
export function getBaseDomain(hostname) {
  const parts = hostname.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  const ccSecondLevel = new Set(['co.uk', 'ac.uk', 'ac.in', 'edu.au', 'co.in', 'com.au', 'org.uk']);
  if (ccSecondLevel.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

/**
 * Detects potential brand impersonation or typosquatting in a domain.
 */
export function detectBrandImpersonation(hostname) {
  const base = getBaseDomain(hostname);
  const baseLabel = base.split('.')[0];
  const normLabel = normalizeLookalike(baseLabel);
  const fullLower = hostname.toLowerCase();
  const normFull = normalizeLookalike(fullLower);
  const tokens = baseLabel.split('-').filter(Boolean);

  for (const brand of PROTECTED_BRANDS) {
    if (base === brand) return null; // Exact legitimate domain

    const brandLabel = brand.split('.')[0];
    // Subdomain or hyphenated impersonation like paypal-verify.com or micros0ft-login.xyz
    if ((fullLower.includes(brandLabel) || normFull.includes(brandLabel)) && base !== brand) {
      return {
        brand,
        reason: `Domain contains "${brandLabel}" lookalike but is not official "${brand}"`,
      };
    }

    // Typosquatting / homoglyph check on full label or hyphenated tokens
    if (brandLabel.length >= 4) {
      const candidates = [baseLabel, ...tokens];
      for (const cand of candidates) {
        if (cand.length < 4) continue;
        const dist = levenshtein(cand, brandLabel);
        const normCand = normalizeLookalike(cand);
        const normDist = levenshtein(normCand, brandLabel);
        if ((dist > 0 && dist <= 2) || (normDist <= 1 && cand !== brandLabel)) {
          return {
            brand,
            reason: `Domain "${base}" closely resembles "${brand}" (possible typosquatting)`,
          };
        }
      }
    }
  }
  return null;
}

/**
 * Extracts HTTP/HTTPS URLs from free-form text (e.g. an email body).
 */
export function extractUrlsFromText(text) {
  if (!text || typeof text !== 'string') return [];
  const matches = text.match(/https?:\/\/[^\s<>"')]+/gi) || [];
  const cleaned = matches.map((u) => u.replace(/[.,;!?]+$/, ''));
  return [...new Set(cleaned)].slice(0, 10);
}

/**
 * Checks whether a domain looks like an educational institution.
 */
export function isEducationalDomain(domain) {
  const d = domain.toLowerCase();
  return d.endsWith('.edu') || d.includes('.edu.') || d.endsWith('.ac.in') || d.endsWith('.ac.uk');
}

/**
 * Detects Telegram bot / IP-grabber / camera-phishing URL patterns like /c/?id=5700619332 or /p?id=123456.
 */
export function detectTrackingBotPattern(parsedUrl) {
  const path = parsedUrl.pathname || '';
  const search = parsedUrl.search || '';
  const idParam = parsedUrl.searchParams.get('id') || parsedUrl.searchParams.get('chat_id') || parsedUrl.searchParams.get('uid');

  const shortGenericPath = /^\/[a-zA-Z]{1,3}\/?$/.test(path);
  const numericId = idParam && /^\d{6,15}$/.test(idParam);

  if (shortGenericPath && numericId) {
    return {
      matched: true,
      reason: `Short tracking path "${path}" with numeric ID (${idParam}) matches Telegram bot / IP-grabber link patterns.`,
    };
  }
  if (/[?&](chat_id|tg_id|bot_id|victim|grab)=/i.test(search)) {
    return {
      matched: true,
      reason: 'Query parameters match known bot/tracker exfiltration templates.',
    };
  }
  return { matched: false };
}

/**
 * Checks if a subdomain label looks randomly generated (e.g. "famofcfallxd").
 */
export function isHighEntropySubdomain(hostname, baseDomain) {
  if (!hostname || hostname === baseDomain) return false;
  const sub = hostname.slice(0, hostname.length - baseDomain.length).replace(/\.$/, '');
  const firstLabel = sub.split('.')[0] || '';
  if (firstLabel.length < 8) return false;
  // 5+ consecutive consonants or very low vowel ratio
  const hasConsonantCluster = /[bcdfghjklmnpqrstvwxyz]{5,}/i.test(firstLabel);
  const vowels = (firstLabel.match(/[aeiou]/gi) || []).length;
  const ratio = vowels / firstLabel.length;
  return hasConsonantCluster || ratio < 0.2;
}

/**
 * Maps numeric risk score (0-100) to verdict & severity.
 */
export function scoreToVerdict(score) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  if (clamped >= 60) {
    return { score: clamped, verdict: 'High Risk', level: 'danger', summary: 'Strong indicators of phishing, spoofing, or malicious activity.' };
  }
  if (clamped >= 30) {
    return { score: clamped, verdict: 'Suspicious', level: 'warning', summary: 'Multiple caution signals detected. Verify through an official channel before trusting.' };
  }
  return { score: clamped, verdict: 'Low Risk / Likely Safe', level: 'safe', summary: 'No major threat signals found, though standard caution always applies.' };
}
