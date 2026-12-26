// VaultGate — URL normalization, site pattern matching, and protected browser URL guards

const INTERNAL_GUARD_RULES = [
  { key: "extensions", label: "Extensions page", prefixes: ["chrome://extensions", "edge://extensions", "brave://extensions", "opera://extensions", "vivaldi://extensions"] },
  { key: "reset", label: "Browser reset settings", prefixes: ["chrome://settings/reset", "edge://settings/reset", "brave://settings/reset"] },
  { key: "clearData", label: "Clear browsing data", prefixes: ["chrome://settings/clearbrowserdata", "edge://settings/clearbrowserdata"] },
  { key: "flags", label: "Experimental flags", prefixes: ["chrome://flags", "edge://flags", "brave://flags"] },
  { key: "policy", label: "Enterprise policy page", prefixes: ["chrome://policy", "edge://policy", "brave://policy"] }
];

const ALLOWED_REDIRECT_PROTOCOLS = new Set(["http:", "https:", "chrome:", "edge:", "brave:", "opera:", "vivaldi:"]);

/**
 * Clean a user-submitted site rule into a canonical pattern string.
 * Supports:
 *  - Domain rules: "youtube.com" (also strips protocol, www., trailing slash)
 *  - Path prefix rules: "github.com/settings"
 *  - Wildcard rules: "*.reddit.com/*"
 * @param {string} raw
 * @returns {{pattern: string, type: 'domain' | 'path' | 'wildcard'} | null}
 */
export function normalizeRuleInput(raw) {
  let input = String(raw || "").trim().toLowerCase();
  if (!input) return null;

  // Reject internal schemes or unsafe schemes as user site rules
  if (/^(javascript|data|blob|file|chrome|chrome-extension|edge|brave|about):/i.test(input)) {
    return null;
  }

  // Strip protocol if present
  input = input.replace(/^https?:\/\//i, "");
  // Strip query & hash for cleaner matching
  input = input.split("#")[0].split("?")[0];
  // Remove trailing slash
  input = input.replace(/\/+$/, "");

  if (!input) return null;

  if (input.includes("*")) {
    // Basic validation: must contain at least one dot or alphanumeric host part
    if (!/^[a-z0-9.*:/-]+$/.test(input)) return null;
    return { pattern: input, type: "wildcard" };
  }

  // Strip leading www. for domain & path rules so www.example.com and example.com unify
  if (input.startsWith("www.")) {
    input = input.slice(4);
  }

  // Strip port? Keep host:port if explicitly provided, else check host
  const slashIdx = input.indexOf("/");
  const hostPart = slashIdx === -1 ? input : input.slice(0, slashIdx);
  const pathPart = slashIdx === -1 ? "" : input.slice(slashIdx);

  if (!hostPart || !/^[a-z0-9.-]+(:\d{1,5})?$/.test(hostPart)) {
    return null;
  }
  if (hostPart.startsWith(".") || hostPart.endsWith(".") || hostPart.includes("..")) {
    return null;
  }

  if (pathPart) {
    return { pattern: `${hostPart}${pathPart}`, type: "path" };
  }
  return { pattern: hostPart, type: "domain" };
}

/**
 * Extract canonical hostname (without leading www.) from an HTTP(S) URL.
 * @param {string} urlStr
 * @returns {string | null}
 */
export function extractDomainFromUrl(urlStr) {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return null;
  }
}

/**
 * Convert a wildcard string (with * only) into a safe anchored RegExp.
 * @param {string} wildcard
 * @returns {RegExp}
 */
function wildcardToRegex(wildcard) {
  const escaped = wildcard.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
}

/**
 * Check if a given URL matches a single locked site rule object.
 * @param {string} urlStr
 * @param {{pattern: string, type?: string, enabled?: boolean}} rule
 * @returns {boolean}
 */
export function urlMatchesRule(urlStr, rule) {
  if (!rule || rule.enabled === false || !rule.pattern) return false;
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;

  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^www\./, "");
  const hostWithPort = parsed.port ? `${bareHost}:${parsed.port}` : bareHost;
  const pathname = parsed.pathname.toLowerCase();
  const pattern = rule.pattern.toLowerCase();
  const type = rule.type || (pattern.includes("*") ? "wildcard" : pattern.includes("/") ? "path" : "domain");

  if (type === "wildcard") {
    const targetFull = `${host}${pathname}`;
    const targetBare = `${bareHost}${pathname}`;
    const rx = wildcardToRegex(pattern);
    return rx.test(targetFull) || rx.test(targetBare);
  }

  if (type === "path") {
    const slashIdx = pattern.indexOf("/");
    const ruleHost = pattern.slice(0, slashIdx).replace(/^www\./, "");
    const rulePath = pattern.slice(slashIdx);
    const hostMatches =
      hostWithPort === ruleHost ||
      bareHost === ruleHost ||
      bareHost.endsWith(`.${ruleHost}`);
    if (!hostMatches) return false;
    return pathname === rulePath || pathname.startsWith(`${rulePath}/`);
  }

  // Domain match (includes subdomains & exact host:port)
  const cleanRule = pattern.replace(/^www\./, "");
  if (cleanRule.includes(":")) {
    return hostWithPort === cleanRule;
  }
  return bareHost === cleanRule || bareHost.endsWith(`.${cleanRule}`);
}

/**
 * Find the first matching active rule for a URL.
 * @param {string} urlStr
 * @param {Array} rules
 * @returns {object | null}
 */
export function findMatchingRule(urlStr, rules) {
  if (!Array.isArray(rules) || !urlStr) return null;
  for (const rule of rules) {
    if (urlMatchesRule(urlStr, rule)) {
      return rule;
    }
  }
  return null;
}

/**
 * Check if a URL is a guarded browser internal page (e.g., chrome://extensions).
 * @param {string} urlStr
 * @param {object} guardSettings
 * @returns {{key: string, label: string} | null}
 */
export function findGuardedInternalPage(urlStr, guardSettings) {
  if (!urlStr || !guardSettings || !guardSettings.enabled) return null;
  const lower = urlStr.toLowerCase();
  for (const item of INTERNAL_GUARD_RULES) {
    if (guardSettings[item.key] === false) continue;
    for (const prefix of item.prefixes) {
      if (lower === prefix || lower.startsWith(`${prefix}/`) || lower.startsWith(`${prefix}?`) || lower.startsWith(`${prefix}#`)) {
        return { key: item.key, label: item.label };
      }
    }
  }
  return null;
}

/**
 * Validate a target URL before redirecting back after unlocking (prevents open/unsafe redirects).
 * @param {string} urlStr
 * @returns {boolean}
 */
export function isSafeRedirectUrl(urlStr) {
  if (!urlStr || typeof urlStr !== "string") return false;
  try {
    const parsed = new URL(urlStr);
    return ALLOWED_REDIRECT_PROTOCOLS.has(parsed.protocol);
  } catch {
    return false;
  }
}

/**
 * Return a clean display hostname or label for a URL.
 * @param {string} urlStr
 * @returns {string}
 */
export function getDisplayTarget(urlStr) {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.hostname.replace(/^www\./, "");
    }
    return `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`.replace(/\/$/, "");
  } catch {
    return "this page";
  }
}

export { INTERNAL_GUARD_RULES };
