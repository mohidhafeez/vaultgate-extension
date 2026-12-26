// VaultGate — Manifest V3 Background Service Worker

import {
  hashSecret,
  verifySecret,
  generateOtpCode,
  generateRecoveryKey,
  normalizeRecoveryKey,
  evaluatePasswordStrength,
  maskEmail
} from "./shared/crypto.js";
import {
  getLocalState,
  updateLocalState,
  getSessionState,
  updateSessionState,
  clearAllUnlocks,
  isRuleUnlocked,
  recordFailedAttempt,
  resetFailedAttempts,
  generateId
} from "./shared/storage.js";
import {
  normalizeRuleInput,
  extractDomainFromUrl,
  findMatchingRule,
  findGuardedInternalPage,
  isSafeRedirectUrl
} from "./shared/url-matcher.js";
import {
  isValidEmail,
  isEmailProviderConfigured,
  sendResetEmail
} from "./shared/email.js";

const EXTENSION_ORIGIN = chrome.runtime.getURL("");
const LOCK_PAGE_URL = chrome.runtime.getURL("lock/lock.html");
const OPTIONS_PAGE_URL = chrome.runtime.getURL("options/options.html");
const CONTEXT_MENU_ID = "vaultgate-lock-site";
const CLEANUP_ALARM = "vaultgate-cleanup";
const OTP_TTL_MS = 10 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;

// Ensure untrusted content scripts cannot access chrome.storage.session directly
if (chrome.storage.session?.setAccessLevel) {
  chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
}

function isExtensionPage(url) {
  return typeof url === "string" && url.startsWith(EXTENSION_ORIGIN);
}

function buildLockUrl(targetUrl, reason, meta = {}) {
  const params = new URLSearchParams();
  params.set("target", targetUrl);
  params.set("reason", reason);
  if (meta.ruleId) params.set("ruleId", meta.ruleId);
  if (meta.pattern) params.set("pattern", meta.pattern);
  if (meta.guardLabel) params.set("guardLabel", meta.guardLabel);
  return `${LOCK_PAGE_URL}?${params.toString()}`;
}

function setupContextMenu() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: CONTEXT_MENU_ID,
      title: "Lock this website with VaultGate",
      contexts: ["page"]
    }, () => {
      void chrome.runtime.lastError;
    });
  });
}

function ensureCleanupAlarm() {
  chrome.alarms.get(CLEANUP_ALARM, (alarm) => {
    if (!alarm) {
      chrome.alarms.create(CLEANUP_ALARM, { periodInMinutes: 1 });
    }
  });
}

/**
 * Check whether a URL in a given tab should be redirected to the lock screen.
 * Returns { locked: false } or { locked: true, reason, ruleId?, pattern?, guardLabel? }.
 */
async function evaluateUrlLock(url, tabId) {
  if (!url || isExtensionPage(url)) {
    return { locked: false };
  }

  const state = await getLocalState();
  if (!state.setupComplete || !state.settings.enabled) {
    return { locked: false };
  }

  const session = await getSessionState();
  const now = Date.now();

  // 1) Guarded browser internal pages (chrome://extensions, chrome://settings/reset, etc.)
  const guarded = findGuardedInternalPage(url, state.settings.guard);
  if (guarded) {
    if (session.guardUnlockedUntil > now) {
      return { locked: false };
    }
    return {
      locked: true,
      reason: "guard",
      guardLabel: guarded.label
    };
  }

  // 2) Locked website rules
  const rule = findMatchingRule(url, state.rules);
  if (!rule) {
    return { locked: false };
  }

  if (isRuleUnlocked(rule.id, tabId, session, state.settings.unlockDurationMinutes)) {
    return { locked: false };
  }

  return {
    locked: true,
    reason: "site",
    ruleId: rule.id,
    pattern: rule.pattern
  };
}

/**
 * Check a tab and redirect immediately if its URL is currently locked.
 */
async function enforceTab(tabId, url) {
  if (tabId == null || tabId < 0 || !url) return false;
  const check = await evaluateUrlLock(url, tabId);
  if (!check.locked) return false;

  const lockUrl = buildLockUrl(url, check.reason, {
    ruleId: check.ruleId,
    pattern: check.pattern,
    guardLabel: check.guardLabel
  });

  try {
    await chrome.tabs.update(tabId, { url: lockUrl });
    return true;
  } catch {
    return false;
  }
}

/**
 * Re-check all open tabs and redirect any that are now locked.
 */
async function enforceAllTabs() {
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    if (tab.id != null && tab.url && !isExtensionPage(tab.url)) {
      await enforceTab(tab.id, tab.url);
    }
  }
}

/**
 * Update toolbar icon badge for the given or currently active tab.
 */
async function updateBadge(tabId) {
  try {
    const state = await getLocalState();
    if (!state.settings.showBadge) {
      await chrome.action.setBadgeText({ text: "" });
      return;
    }

    if (!state.setupComplete) {
      await chrome.action.setBadgeText({ text: "!" });
      await chrome.action.setBadgeBackgroundColor({ color: "#9A5A04" });
      return;
    }

    if (!state.settings.enabled) {
      await chrome.action.setBadgeText({ text: "OFF" });
      await chrome.action.setBadgeBackgroundColor({ color: "#70797D" });
      return;
    }

    let targetTab = null;
    if (tabId != null && tabId >= 0) {
      targetTab = await chrome.tabs.get(tabId).catch(() => null);
    } else {
      const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
      targetTab = active || null;
    }

    const session = await getSessionState();
    const guardPaused = session.guardUnlockedUntil > Date.now();

    if (guardPaused) {
      await chrome.action.setBadgeText({ text: "OPEN" });
      await chrome.action.setBadgeBackgroundColor({ color: "#9A5A04" });
      return;
    }

    if (targetTab && targetTab.url && findMatchingRule(targetTab.url, state.rules)) {
      await chrome.action.setBadgeText({ text: "ON" });
      await chrome.action.setBadgeBackgroundColor({ color: "#0F4C5C" });
      return;
    }

    const count = state.rules.filter((r) => r.enabled !== false).length;
    await chrome.action.setBadgeText({ text: count > 0 ? String(count) : "" });
    await chrome.action.setBadgeBackgroundColor({ color: "#0F4C5C" });
  } catch {
    // Ignore transient tab query errors
  }
}

async function sweepExpiredSessions() {
  const session = await getSessionState();
  const now = Date.now();
  let changed = false;

  const nextUnlocked = { ...session.unlockedRules };
  for (const [ruleId, expiry] of Object.entries(nextUnlocked)) {
    if (expiry !== -1 && expiry <= now) {
      delete nextUnlocked[ruleId];
      changed = true;
    }
  }

  let nextGuard = session.guardUnlockedUntil;
  if (nextGuard && nextGuard <= now) {
    nextGuard = 0;
    changed = true;
  }

  let nextAdmin = session.adminUnlockedUntil;
  if (nextAdmin && nextAdmin <= now) {
    nextAdmin = 0;
    changed = true;
  }

  if (changed) {
    await updateSessionState({
      unlockedRules: nextUnlocked,
      guardUnlockedUntil: nextGuard,
      adminUnlockedUntil: nextAdmin
    });
  }
  await updateBadge();
}

async function grantAdminSession(minutes) {
  const durationMs = Math.max(1, Number(minutes || 10)) * 60 * 1000;
  await updateSessionState({ adminUnlockedUntil: Date.now() + durationMs });
}

async function verifyMasterPasswordWithLockout(password) {
  const state = await getLocalState();
  const now = Date.now();
  if (state.authState.lockedUntil > now) {
    return {
      ok: false,
      lockedOut: true,
      lockedUntil: state.authState.lockedUntil,
      error: "Too many failed attempts. Please wait before trying again."
    };
  }

  const valid = await verifySecret(String(password || ""), state.passwordHash);
  if (!valid) {
    const authState = await recordFailedAttempt();
    const isNowLocked = authState.lockedUntil > Date.now();
    return {
      ok: false,
      lockedOut: isNowLocked,
      lockedUntil: authState.lockedUntil,
      failedAttempts: authState.failedAttempts,
      error: isNowLocked
        ? "Too many incorrect attempts. VaultGate is temporarily locked."
        : "Incorrect password."
    };
  }

  await resetFailedAttempts();
  return { ok: true, state };
}

function sanitizeStateForUi(state, session) {
  const now = Date.now();
  return {
    setupComplete: state.setupComplete,
    recoveryEmail: state.recoveryEmail,
    maskedEmail: maskEmail(state.recoveryEmail),
    rules: state.rules,
    settings: state.settings,
    emailConfig: {
      provider: state.emailConfig.provider,
      emailjs: {
        serviceId: state.emailConfig.emailjs.serviceId,
        templateId: state.emailConfig.emailjs.templateId,
        publicKey: state.emailConfig.emailjs.publicKey
      },
      webhook: {
        url: state.emailConfig.webhook.url,
        hasAuthHeader: Boolean(state.emailConfig.webhook.authHeader)
      }
    },
    emailConfigured: isEmailProviderConfigured(state.emailConfig),
    authState: state.authState,
    resetOtpMeta: state.resetOtp
      ? {
          expiresAt: state.resetOtp.expiresAt,
          attemptsLeft: state.resetOtp.attemptsLeft,
          lastSentAt: state.resetOtp.lastSentAt
        }
      : null,
    adminUnlocked: session.adminUnlockedUntil > now,
    adminUnlockedUntil: session.adminUnlockedUntil > now ? session.adminUnlockedUntil : 0,
    guardUnlocked: session.guardUnlockedUntil > now,
    guardUnlockedUntil: session.guardUnlockedUntil > now ? session.guardUnlockedUntil : 0,
    extensionId: chrome.runtime.id
  };
}

function isTrustedExtensionSender(sender) {
  if (sender.id !== chrome.runtime.id) return false;
  if (!sender.url) return false;
  return sender.url.startsWith(EXTENSION_ORIGIN);
}

async function requireAdminSession() {
  const session = await getSessionState();
  if (session.adminUnlockedUntil <= Date.now()) {
    throw new Error("Admin session expired. Please unlock VaultGate settings with your password.");
  }
}

async function handleMessage(message, sender) {
  if (!message || typeof message.type !== "string") {
    return { ok: false, error: "Invalid message." };
  }

  // Content scripts may only ask CHECK_URL (never privileged operations)
  if (message.type === "CHECK_URL") {
    if (sender.id !== chrome.runtime.id || !sender.tab) {
      return { locked: false };
    }
    const targetUrl = String(message.url || sender.tab.url || "");
    const check = await evaluateUrlLock(targetUrl, sender.tab.id);
    if (check.locked && sender.tab.id != null) {
      const lockUrl = buildLockUrl(targetUrl, check.reason, {
        ruleId: check.ruleId,
        pattern: check.pattern,
        guardLabel: check.guardLabel
      });
      await chrome.tabs.update(sender.tab.id, { url: lockUrl }).catch(() => {});
    }
    return { locked: check.locked };
  }

  // All remaining messages require a trusted extension page origin (popup / lock / options)
  if (!isTrustedExtensionSender(sender)) {
    return { ok: false, error: "Unauthorized sender." };
  }

  switch (message.type) {
    case "GET_STATUS": {
      const [state, session] = await Promise.all([getLocalState(), getSessionState()]);
      return { ok: true, data: sanitizeStateForUi(state, session) };
    }

    case "GET_LOCK_CONTEXT": {
      const [state, session] = await Promise.all([getLocalState(), getSessionState()]);
      return {
        ok: true,
        data: {
          setupComplete: state.setupComplete,
          maskedEmail: maskEmail(state.recoveryEmail),
          emailConfigured: isEmailProviderConfigured(state.emailConfig),
          emailProvider: state.emailConfig.provider,
          hasRecoveryKey: Boolean(state.recoveryKeyHash),
          authState: state.authState,
          resetOtpMeta: state.resetOtp
            ? {
                expiresAt: state.resetOtp.expiresAt,
                attemptsLeft: state.resetOtp.attemptsLeft,
                lastSentAt: state.resetOtp.lastSentAt
              }
            : null,
          guardUnlockedUntil: session.guardUnlockedUntil > Date.now() ? session.guardUnlockedUntil : 0
        }
      };
    }

    case "COMPLETE_SETUP": {
      const existing = await getLocalState();
      if (existing.setupComplete) {
        return { ok: false, error: "VaultGate is already configured." };
      }

      const password = String(message.password || "");
      const recoveryEmail = String(message.recoveryEmail || "").trim();
      const strength = evaluatePasswordStrength(password);
      if (!strength.valid) {
        return { ok: false, error: strength.hint };
      }
      if (!isValidEmail(recoveryEmail)) {
        return { ok: false, error: "Please enter a valid recovery email address." };
      }

      const recoveryKey = generateRecoveryKey();
      const [passwordHash, recoveryKeyHash] = await Promise.all([
        hashSecret(password),
        hashSecret(normalizeRecoveryKey(recoveryKey))
      ]);

      const nextEmailConfig = existing.emailConfig;
      if (message.emailConfig && typeof message.emailConfig === "object") {
        nextEmailConfig.provider = message.emailConfig.provider || "none";
        if (message.emailConfig.emailjs) {
          nextEmailConfig.emailjs = {
            serviceId: String(message.emailConfig.emailjs.serviceId || "").trim(),
            templateId: String(message.emailConfig.emailjs.templateId || "").trim(),
            publicKey: String(message.emailConfig.emailjs.publicKey || "").trim()
          };
        }
        if (message.emailConfig.webhook) {
          nextEmailConfig.webhook = {
            url: String(message.emailConfig.webhook.url || "").trim(),
            authHeader: String(message.emailConfig.webhook.authHeader || "").trim()
          };
        }
      }

      await updateLocalState({
        setupComplete: true,
        passwordHash,
        recoveryKeyHash,
        recoveryEmail,
        emailConfig: nextEmailConfig,
        authState: { failedAttempts: 0, lockedUntil: 0 },
        resetOtp: null
      });
      await grantAdminSession(existing.settings.adminSessionMinutes);
      await updateBadge();
      return { ok: true, recoveryKey };
    }

    case "VERIFY_PASSWORD": {
      const result = await verifyMasterPasswordWithLockout(message.password);
      if (!result.ok) {
        return result;
      }

      const state = result.state;
      const session = await getSessionState();

      if (message.intent === "admin") {
        await grantAdminSession(state.settings.adminSessionMinutes);
        return { ok: true };
      }

      if (message.intent === "guard") {
        const mins = Math.max(1, Number(state.settings.guardUnlockMinutes || 5));
        await updateSessionState({
          guardUnlockedUntil: Date.now() + mins * 60 * 1000
        });
        await updateBadge();
        return {
          ok: true,
          redirectUrl: isSafeRedirectUrl(message.targetUrl) ? message.targetUrl : null
        };
      }

      if (message.intent === "site" && message.ruleId) {
        const duration = state.settings.unlockDurationMinutes;
        if (duration === "tab") {
          const tabId = sender.tab?.id;
          if (tabId != null) {
            const tabKey = String(tabId);
            const currentList = Array.isArray(session.tabUnlocks[tabKey]) ? session.tabUnlocks[tabKey] : [];
            if (!currentList.includes(message.ruleId)) {
              currentList.push(message.ruleId);
            }
            await updateSessionState({
              tabUnlocks: {
                ...session.tabUnlocks,
                [tabKey]: currentList
              }
            });
          }
        } else {
          const expiry = duration === "session" ? -1 : Date.now() + Number(duration || 15) * 60 * 1000;
          await updateSessionState({
            unlockedRules: {
              ...session.unlockedRules,
              [message.ruleId]: expiry
            }
          });
        }
        return {
          ok: true,
          redirectUrl: isSafeRedirectUrl(message.targetUrl) ? message.targetUrl : null
        };
      }

      return { ok: true };
    }

    case "QUICK_LOCK_SITE": {
      const state = await getLocalState();
      if (!state.setupComplete) {
        return { ok: false, error: "Finish initial setup first." };
      }

      const rawInput = message.pattern || message.url || "";
      const normalized = normalizeRuleInput(rawInput);
      if (!normalized) {
        return { ok: false, error: "Enter a valid domain or URL pattern (e.g., youtube.com)." };
      }

      const duplicate = state.rules.find((r) => r.pattern === normalized.pattern);
      if (duplicate) {
        if (duplicate.enabled === false) {
          const nextRules = state.rules.map((r) =>
            r.id === duplicate.id ? { ...r, enabled: true } : r
          );
          await updateLocalState({ rules: nextRules });
          await updateBadge();
          await enforceAllTabs();
          return { ok: true, rule: { ...duplicate, enabled: true }, alreadyExisted: true };
        }
        return { ok: true, rule: duplicate, alreadyExisted: true };
      }

      const newRule = {
        id: generateId(),
        pattern: normalized.pattern,
        type: normalized.type,
        label: String(message.label || "").trim().slice(0, 48),
        enabled: true,
        createdAt: Date.now()
      };
      await updateLocalState({ rules: [newRule, ...state.rules] });
      await updateBadge();
      if (message.lockImmediately !== false) {
        await enforceAllTabs();
      }
      return { ok: true, rule: newRule };
    }

    case "DELETE_RULE": {
      await requireAdminSession();
      const state = await getLocalState();
      const nextRules = state.rules.filter((r) => r.id !== message.ruleId);
      await updateLocalState({ rules: nextRules });
      await updateBadge();
      return { ok: true, rules: nextRules };
    }

    case "TOGGLE_RULE": {
      await requireAdminSession();
      const state = await getLocalState();
      const nextRules = state.rules.map((r) =>
        r.id === message.ruleId ? { ...r, enabled: Boolean(message.enabled) } : r
      );
      await updateLocalState({ rules: nextRules });
      await updateBadge();
      if (message.enabled) {
        await enforceAllTabs();
      }
      return { ok: true, rules: nextRules };
    }

    case "RELOCK_ALL": {
      await clearAllUnlocks();
      await updateBadge();
      await enforceAllTabs();
      return { ok: true };
    }

    case "RELOCK_GUARD": {
      await updateSessionState({ guardUnlockedUntil: 0 });
      await updateBadge();
      await enforceAllTabs();
      return { ok: true };
    }

    case "LOCK_ADMIN": {
      await updateSessionState({ adminUnlockedUntil: 0 });
      return { ok: true };
    }

    case "PAUSE_GUARD_TEMP": {
      await requireAdminSession();
      const state = await getLocalState();
      const mins = Math.max(1, Number(state.settings.guardUnlockMinutes || 5));
      const until = Date.now() + mins * 60 * 1000;
      await updateSessionState({ guardUnlockedUntil: until });
      await updateBadge();
      return { ok: true, guardUnlockedUntil: until };
    }

    case "SAVE_SETTINGS": {
      await requireAdminSession();
      const state = await getLocalState();
      const patch = message.settings || {};
      const nextSettings = {
        ...state.settings,
        enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : state.settings.enabled,
        unlockDurationMinutes:
          patch.unlockDurationMinutes === "session" || patch.unlockDurationMinutes === "tab"
            ? patch.unlockDurationMinutes
            : Number(patch.unlockDurationMinutes || state.settings.unlockDurationMinutes),
        adminSessionMinutes: Math.min(60, Math.max(2, Number(patch.adminSessionMinutes || state.settings.adminSessionMinutes))),
        guardUnlockMinutes: Math.min(30, Math.max(1, Number(patch.guardUnlockMinutes || state.settings.guardUnlockMinutes))),
        showBadge: patch.showBadge !== undefined ? Boolean(patch.showBadge) : state.settings.showBadge,
        guard: {
          ...state.settings.guard,
          ...(patch.guard || {})
        }
      };

      const updates = { settings: nextSettings };
      if (message.recoveryEmail !== undefined) {
        if (!isValidEmail(message.recoveryEmail)) {
          return { ok: false, error: "Please enter a valid recovery email address." };
        }
        updates.recoveryEmail = String(message.recoveryEmail).trim();
      }
      await updateLocalState(updates);
      await updateBadge();
      if (nextSettings.enabled) {
        await enforceAllTabs();
      }
      return { ok: true, settings: nextSettings };
    }

    case "SAVE_EMAIL_CONFIG": {
      await requireAdminSession();
      const state = await getLocalState();
      const cfg = message.emailConfig || {};
      const provider = ["none", "emailjs", "webhook"].includes(cfg.provider) ? cfg.provider : "none";

      const nextEmailConfig = {
        provider,
        emailjs: {
          serviceId: String(cfg.emailjs?.serviceId ?? state.emailConfig.emailjs.serviceId).trim(),
          templateId: String(cfg.emailjs?.templateId ?? state.emailConfig.emailjs.templateId).trim(),
          publicKey: String(cfg.emailjs?.publicKey ?? state.emailConfig.emailjs.publicKey).trim()
        },
        webhook: {
          url: String(cfg.webhook?.url ?? state.emailConfig.webhook.url).trim(),
          authHeader:
            cfg.webhook?.keepExistingAuthHeader
              ? state.emailConfig.webhook.authHeader
              : String(cfg.webhook?.authHeader || "").trim()
        }
      };

      if (provider !== "none" && !isEmailProviderConfigured(nextEmailConfig)) {
        return {
          ok: false,
          error:
            provider === "emailjs"
              ? "Please fill in Service ID, Template ID, and Public Key for EmailJS."
              : "Please enter a valid HTTPS webhook URL (or http://localhost for local testing)."
        };
      }

      const updates = { emailConfig: nextEmailConfig };
      if (message.recoveryEmail !== undefined) {
        if (!isValidEmail(message.recoveryEmail)) {
          return { ok: false, error: "Please enter a valid recovery email address." };
        }
        updates.recoveryEmail = String(message.recoveryEmail).trim();
      }

      await updateLocalState(updates);
      return { ok: true, emailConfigured: isEmailProviderConfigured(nextEmailConfig) };
    }

    case "SEND_TEST_EMAIL": {
      await requireAdminSession();
      const state = await getLocalState();
      const testCode = generateOtpCode();
      await sendResetEmail({
        emailConfig: state.emailConfig,
        toEmail: state.recoveryEmail,
        code: testCode,
        expiresInMinutes: 10,
        isTest: true
      });
      return { ok: true, sentTo: maskEmail(state.recoveryEmail) };
    }

    case "REQUEST_RESET_OTP": {
      const state = await getLocalState();
      if (!state.setupComplete) {
        return { ok: false, error: "VaultGate has not been set up yet." };
      }
      if (!isEmailProviderConfigured(state.emailConfig)) {
        return {
          ok: false,
          error: "Email delivery is not configured yet. Use your backup Recovery Key, or configure EmailJS / a Webhook in Settings once unlocked."
        };
      }

      const now = Date.now();
      if (state.resetOtp && now - state.resetOtp.lastSentAt < OTP_RESEND_COOLDOWN_MS) {
        const waitSec = Math.ceil((OTP_RESEND_COOLDOWN_MS - (now - state.resetOtp.lastSentAt)) / 1000);
        return { ok: false, error: `Please wait ${waitSec}s before requesting another code.` };
      }

      const code = generateOtpCode();
      const hashRecord = await hashSecret(code, 80000);

      await sendResetEmail({
        emailConfig: state.emailConfig,
        toEmail: state.recoveryEmail,
        code,
        expiresInMinutes: 10,
        isTest: false
      });

      const resetOtp = {
        hashRecord,
        expiresAt: now + OTP_TTL_MS,
        attemptsLeft: OTP_MAX_ATTEMPTS,
        lastSentAt: now
      };
      await updateLocalState({ resetOtp });
      return {
        ok: true,
        maskedEmail: maskEmail(state.recoveryEmail),
        expiresAt: resetOtp.expiresAt
      };
    }

    case "RESET_PASSWORD_WITH_OTP": {
      const state = await getLocalState();
      const otp = String(message.otp || "").replace(/\D/g, "");
      const newPassword = String(message.newPassword || "");

      if (!state.resetOtp) {
        return { ok: false, error: "Request a reset code first." };
      }
      if (Date.now() > state.resetOtp.expiresAt) {
        await updateLocalState({ resetOtp: null });
        return { ok: false, error: "This reset code has expired. Please request a new code." };
      }
      if (state.resetOtp.attemptsLeft <= 0) {
        await updateLocalState({ resetOtp: null });
        return { ok: false, error: "Too many incorrect codes. Please request a new reset code." };
      }

      const strength = evaluatePasswordStrength(newPassword);
      if (!strength.valid) {
        return { ok: false, error: strength.hint };
      }

      const valid = await verifySecret(otp, state.resetOtp.hashRecord);
      if (!valid) {
        const remaining = state.resetOtp.attemptsLeft - 1;
        await updateLocalState({
          resetOtp: remaining > 0 ? { ...state.resetOtp, attemptsLeft: remaining } : null
        });
        return {
          ok: false,
          error:
            remaining > 0
              ? `Incorrect code. ${remaining} attempt${remaining === 1 ? "" : "s"} remaining.`
              : "Too many incorrect codes. Please request a new one."
        };
      }

      const newRecoveryKey = generateRecoveryKey();
      const [passwordHash, recoveryKeyHash] = await Promise.all([
        hashSecret(newPassword),
        hashSecret(normalizeRecoveryKey(newRecoveryKey))
      ]);
      await updateLocalState({
        passwordHash,
        recoveryKeyHash,
        resetOtp: null,
        authState: { failedAttempts: 0, lockedUntil: 0 }
      });
      await clearAllUnlocks();
      await grantAdminSession(state.settings.adminSessionMinutes);
      return { ok: true, recoveryKey: newRecoveryKey };
    }

    case "RESET_PASSWORD_WITH_RECOVERY_KEY": {
      const state = await getLocalState();
      const normalized = normalizeRecoveryKey(message.recoveryKey);
      const newPassword = String(message.newPassword || "");

      if (state.authState.lockedUntil > Date.now()) {
        return {
          ok: false,
          lockedOut: true,
          lockedUntil: state.authState.lockedUntil,
          error: "Too many failed attempts. Please wait before trying again."
        };
      }

      const strength = evaluatePasswordStrength(newPassword);
      if (!strength.valid) {
        return { ok: false, error: strength.hint };
      }

      const valid = await verifySecret(normalized, state.recoveryKeyHash);
      if (!valid) {
        const authState = await recordFailedAttempt();
        return {
          ok: false,
          lockedOut: authState.lockedUntil > Date.now(),
          lockedUntil: authState.lockedUntil,
          error: "Invalid recovery key."
        };
      }

      const newRecoveryKey = generateRecoveryKey();
      const [passwordHash, recoveryKeyHash] = await Promise.all([
        hashSecret(newPassword),
        hashSecret(normalizeRecoveryKey(newRecoveryKey))
      ]);
      await updateLocalState({
        passwordHash,
        recoveryKeyHash,
        resetOtp: null,
        authState: { failedAttempts: 0, lockedUntil: 0 }
      });
      await clearAllUnlocks();
      await grantAdminSession(state.settings.adminSessionMinutes);
      return { ok: true, recoveryKey: newRecoveryKey };
    }

    case "CHANGE_PASSWORD": {
      await requireAdminSession();
      const verify = await verifyMasterPasswordWithLockout(message.currentPassword);
      if (!verify.ok) return verify;

      const strength = evaluatePasswordStrength(message.newPassword);
      if (!strength.valid) {
        return { ok: false, error: strength.hint };
      }

      const passwordHash = await hashSecret(String(message.newPassword));
      await updateLocalState({
        passwordHash,
        resetOtp: null
      });
      await clearAllUnlocks();
      await grantAdminSession(verify.state.settings.adminSessionMinutes);
      return { ok: true };
    }

    case "REGENERATE_RECOVERY_KEY": {
      await requireAdminSession();
      const verify = await verifyMasterPasswordWithLockout(message.currentPassword);
      if (!verify.ok) return verify;

      const recoveryKey = generateRecoveryKey();
      const recoveryKeyHash = await hashSecret(normalizeRecoveryKey(recoveryKey));
      await updateLocalState({ recoveryKeyHash });
      return { ok: true, recoveryKey };
    }

    default:
      return { ok: false, error: `Unknown command: ${message.type}` };
  }
}

// --- Event Listeners ---

chrome.runtime.onInstalled.addListener(async (details) => {
  setupContextMenu();
  ensureCleanupAlarm();
  await updateBadge();

  if (details.reason === "install") {
    const state = await getLocalState();
    if (!state.setupComplete) {
      await chrome.tabs.create({ url: `${OPTIONS_PAGE_URL}?welcome=1` });
    }
  }
});

chrome.runtime.onStartup.addListener(async () => {
  setupContextMenu();
  ensureCleanupAlarm();
  await sweepExpiredSessions();
  await enforceAllTabs();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === CLEANUP_ALARM) {
    sweepExpiredSessions();
  }
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== CONTEXT_MENU_ID || !tab?.url) return;
  const domain = extractDomainFromUrl(tab.url);
  if (!domain) return;

  const state = await getLocalState();
  if (!state.setupComplete) {
    await chrome.tabs.create({ url: `${OPTIONS_PAGE_URL}?welcome=1` });
    return;
  }

  const normalized = normalizeRuleInput(domain);
  if (!normalized) return;

  if (!state.rules.some((r) => r.pattern === normalized.pattern)) {
    const newRule = {
      id: generateId(),
      pattern: normalized.pattern,
      type: normalized.type,
      label: "",
      enabled: true,
      createdAt: Date.now()
    };
    await updateLocalState({ rules: [newRule, ...state.rules] });
  }
  await updateBadge(tab.id);
  await enforceTab(tab.id, tab.url);
});

// Fast interception before navigation completes
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  enforceTab(details.tabId, details.url);
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  enforceTab(details.tabId, details.url);
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  enforceTab(details.tabId, details.url);
});

// Catch chrome://extensions, browser UI URL changes, and SPA updates
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || (changeInfo.status === "loading" ? tab.url : null);
  if (url) {
    enforceTab(tabId, url);
  }
  if (tab.active && (changeInfo.url || changeInfo.status === "complete")) {
    updateBadge(tabId);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab?.url) {
      await enforceTab(tabId, tab.url);
    }
  } catch {
    // Tab may already be closed
  }
  await updateBadge(tabId);
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const session = await getSessionState();
  const key = String(tabId);
  if (session.tabUnlocks[key]) {
    const nextTabUnlocks = { ...session.tabUnlocks };
    delete nextTabUnlocks[key];
    await updateSessionState({ tabUnlocks: nextTabUnlocks });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then(sendResponse)
    .catch((err) => {
      sendResponse({ ok: false, error: err?.message || "Unexpected error." });
    });
  return true; // keep channel open for async response
});
