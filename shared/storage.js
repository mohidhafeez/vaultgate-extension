// VaultGate — Storage schema helpers (chrome.storage.local + chrome.storage.session)

export const DEFAULT_LOCAL_STATE = {
  setupComplete: false,
  passwordHash: null, // { algo, iterations, salt, hash }
  recoveryKeyHash: null, // { algo, iterations, salt, hash }
  recoveryEmail: "",
  rules: [], // [{ id, pattern, type, label, enabled, createdAt }]
  settings: {
    enabled: true,
    unlockDurationMinutes: 15, // 5, 15, 30, 60, 'session', 'tab'
    adminSessionMinutes: 10,
    guardUnlockMinutes: 5,
    lockNewTabs: false,
    showBadge: true,
    guard: {
      enabled: true,
      extensions: true,
      reset: true,
      clearData: false,
      flags: true,
      policy: true
    }
  },
  emailConfig: {
    provider: "none", // "none" | "emailjs" | "webhook"
    emailjs: {
      serviceId: "",
      templateId: "",
      publicKey: ""
    },
    webhook: {
      url: "",
      authHeader: ""
    }
  },
  authState: {
    failedAttempts: 0,
    lockedUntil: 0
  },
  resetOtp: null, // { hashRecord, expiresAt, attemptsLeft, lastSentAt }
  updatedAt: 0
};

export const DEFAULT_SESSION_STATE = {
  // Map of ruleId -> expiry timestamp (ms) or -1 for full browser session
  unlockedRules: {},
  // Map of tabId -> array of unlocked ruleIds (used when unlockDurationMinutes === 'tab')
  tabUnlocks: {},
  // Timestamp until chrome://extensions & internal guards are paused
  guardUnlockedUntil: 0,
  // Timestamp until options console stays unlocked
  adminUnlockedUntil: 0
};

/**
 * Safely deep-merge stored objects with defaults so schema updates never break.
 */
function mergeWithDefaults(stored) {
  const s = stored || {};
  return {
    ...DEFAULT_LOCAL_STATE,
    ...s,
    settings: {
      ...DEFAULT_LOCAL_STATE.settings,
      ...(s.settings || {}),
      guard: {
        ...DEFAULT_LOCAL_STATE.settings.guard,
        ...((s.settings && s.settings.guard) || {})
      }
    },
    emailConfig: {
      ...DEFAULT_LOCAL_STATE.emailConfig,
      ...(s.emailConfig || {}),
      emailjs: {
        ...DEFAULT_LOCAL_STATE.emailConfig.emailjs,
        ...((s.emailConfig && s.emailConfig.emailjs) || {})
      },
      webhook: {
        ...DEFAULT_LOCAL_STATE.emailConfig.webhook,
        ...((s.emailConfig && s.emailConfig.webhook) || {})
      }
    },
    authState: {
      ...DEFAULT_LOCAL_STATE.authState,
      ...(s.authState || {})
    },
    rules: Array.isArray(s.rules) ? s.rules : []
  };
}

export async function getLocalState() {
  const raw = await chrome.storage.local.get(null);
  return mergeWithDefaults(raw);
}

export async function updateLocalState(patch) {
  await chrome.storage.local.set({
    ...patch,
    updatedAt: Date.now()
  });
}

export async function getSessionState() {
  if (!chrome.storage.session) {
    return { ...DEFAULT_SESSION_STATE };
  }
  const raw = await chrome.storage.session.get(null);
  return {
    unlockedRules: raw.unlockedRules && typeof raw.unlockedRules === "object" ? raw.unlockedRules : {},
    tabUnlocks: raw.tabUnlocks && typeof raw.tabUnlocks === "object" ? raw.tabUnlocks : {},
    guardUnlockedUntil: Number(raw.guardUnlockedUntil || 0),
    adminUnlockedUntil: Number(raw.adminUnlockedUntil || 0)
  };
}

export async function updateSessionState(patch) {
  if (!chrome.storage.session) return;
  await chrome.storage.session.set(patch);
}

export async function clearAllUnlocks() {
  await updateSessionState({
    unlockedRules: {},
    tabUnlocks: {},
    guardUnlockedUntil: 0,
    adminUnlockedUntil: 0
  });
}

/**
 * Determine whether a rule is currently unlocked for a given tab.
 */
export function isRuleUnlocked(ruleId, tabId, sessionState, unlockDurationMinutes) {
  const now = Date.now();
  if (unlockDurationMinutes === "tab") {
    const tabList = sessionState.tabUnlocks[String(tabId)];
    return Array.isArray(tabList) && tabList.includes(ruleId);
  }
  const expiresAt = sessionState.unlockedRules[ruleId];
  if (expiresAt === -1) return true;
  if (typeof expiresAt === "number" && expiresAt > now) return true;
  return false;
}

/**
 * Record a failed password attempt and calculate exponential cooldown.
 */
export async function recordFailedAttempt() {
  const state = await getLocalState();
  const attempts = (state.authState.failedAttempts || 0) + 1;
  let lockoutMs = 0;
  if (attempts >= 10) {
    lockoutMs = 5 * 60 * 1000;
  } else if (attempts >= 8) {
    lockoutMs = 2 * 60 * 1000;
  } else if (attempts >= 5) {
    lockoutMs = 30 * 1000;
  }
  const lockedUntil = lockoutMs > 0 ? Date.now() + lockoutMs : 0;
  const authState = { failedAttempts: attempts, lockedUntil };
  await updateLocalState({ authState });
  return authState;
}

export async function resetFailedAttempts() {
  await updateLocalState({
    authState: { failedAttempts: 0, lockedUntil: 0 }
  });
}

/**
 * Generate a compact unique ID for a rule.
 */
export function generateId() {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
