import { evaluatePasswordStrength } from "../shared/crypto.js";
import { getDisplayTarget, isSafeRedirectUrl } from "../shared/url-matcher.js";
import { animateCipherReveal, triggerPulseClass } from "../shared/cipher-fx.js";

const params = new URLSearchParams(location.search);
const targetUrl = params.get("target") || "";
const reason = params.get("reason") || "site"; // "site" | "guard" | "admin"
const ruleId = params.get("ruleId") || "";
const pattern = params.get("pattern") || "";
const guardLabel = params.get("guardLabel") || "Browser settings";

// Elements
const lockCard = document.getElementById("lockCard");
const vaultSeal = document.getElementById("vaultSeal");
const enclaveStatusBadge = document.getElementById("enclaveStatusBadge");

const unlockPanel = document.getElementById("unlockPanel");
const recoveryPanel = document.getElementById("recoveryPanel");
const resetSuccessPanel = document.getElementById("resetSuccessPanel");

const lockTitle = document.getElementById("lockTitle");
const lockSubtitle = document.getElementById("lockSubtitle");
const targetLabel = document.getElementById("targetLabel");

const unlockForm = document.getElementById("unlockForm");
const passwordInput = document.getElementById("passwordInput");
const togglePasswordBtn = document.getElementById("togglePasswordBtn");
const unlockAlert = document.getElementById("unlockAlert");
const unlockSubmitBtn = document.getElementById("unlockSubmitBtn");
const unlockSubmitText = document.getElementById("unlockSubmitText");
const goBackBtn = document.getElementById("goBackBtn");
const forgotBtn = document.getElementById("forgotBtn");

const tabEmail = document.getElementById("tabEmail");
const tabKey = document.getElementById("tabKey");
const emailResetPane = document.getElementById("emailResetPane");
const keyResetPane = document.getElementById("keyResetPane");
const emailNotConfiguredBox = document.getElementById("emailNotConfiguredBox");
const emailConfiguredBox = document.getElementById("emailConfiguredBox");
const maskedEmailText = document.getElementById("maskedEmailText");
const sendOtpBtn = document.getElementById("sendOtpBtn");
const otpResetForm = document.getElementById("otpResetForm");
const otpInput = document.getElementById("otpInput");
const otpNewPassword = document.getElementById("otpNewPassword");
const otpConfirmPassword = document.getElementById("otpConfirmPassword");
const otpStrengthBar = document.getElementById("otpStrengthBar");
const otpStrengthHint = document.getElementById("otpStrengthHint");
const otpSubmitBtn = document.getElementById("otpSubmitBtn");

const keyResetForm = document.getElementById("keyResetForm");
const recoveryKeyInput = document.getElementById("recoveryKeyInput");
const keyNewPassword = document.getElementById("keyNewPassword");
const keyConfirmPassword = document.getElementById("keyConfirmPassword");
const keyStrengthBar = document.getElementById("keyStrengthBar");
const keyStrengthHint = document.getElementById("keyStrengthHint");
const keySubmitBtn = document.getElementById("keySubmitBtn");

const recoveryAlert = document.getElementById("recoveryAlert");
const backToUnlockBtn = document.getElementById("backToUnlockBtn");

const rotatedRecoveryKey = document.getElementById("rotatedRecoveryKey");
const copyRotatedKeyBtn = document.getElementById("copyRotatedKeyBtn");
const downloadRotatedKeyBtn = document.getElementById("downloadRotatedKeyBtn");
const continueAfterResetBtn = document.getElementById("continueAfterResetBtn");

let lockoutTimer = null;
let resendTimer = null;
let latestRotatedKey = "";

function send(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (res) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(res || { ok: false, error: "No response from VaultGate." });
    });
  });
}

function setCardVisualState(state) {
  lockCard.classList.remove("is-verifying", "is-error", "is-unlocked");
  vaultSeal.classList.remove("is-verifying", "is-error", "is-unlocked");
  if (state) {
    lockCard.classList.add(`is-${state}`);
    vaultSeal.classList.add(`is-${state}`);
  }
}

function showAlert(el, message, kind = "error") {
  el.textContent = message;
  el.className = `alert alert-${kind}`;
  el.classList.remove("hidden");
}

function hideAlert(el) {
  el.classList.add("hidden");
  el.textContent = "";
}

function bindStrengthMeter(inputEl, barEl, hintEl) {
  inputEl.addEventListener("input", () => {
    const info = evaluatePasswordStrength(inputEl.value);
    barEl.dataset.score = String(info.score);
    hintEl.textContent = info.hint;
  });
}

function startLockoutCountdown(lockedUntil) {
  clearInterval(lockoutTimer);
  setCardVisualState("error");
  enclaveStatusBadge.textContent = "Lockout Active";
  enclaveStatusBadge.className = "badge badge-paused";

  const update = () => {
    const remainingMs = lockedUntil - Date.now();
    if (remainingMs <= 0) {
      clearInterval(lockoutTimer);
      setCardVisualState(null);
      enclaveStatusBadge.textContent = "Enclave Armed";
      enclaveStatusBadge.className = "badge badge-active";
      unlockSubmitBtn.disabled = false;
      passwordInput.disabled = false;
      unlockSubmitText.textContent = "Authenticate & unlock";
      hideAlert(unlockAlert);
      return;
    }
    const secs = Math.ceil(remainingMs / 1000);
    unlockSubmitBtn.disabled = true;
    passwordInput.disabled = true;
    unlockSubmitText.textContent = `Locked (${secs}s)`;
    showAlert(unlockAlert, `Too many failed attempts. Please wait ${secs}s before trying again.`, "error");
  };
  update();
  lockoutTimer = setInterval(update, 500);
}

function startResendCooldown(sentAt) {
  clearInterval(resendTimer);
  const cooldownMs = 60 * 1000;
  const update = () => {
    const wait = sentAt + cooldownMs - Date.now();
    if (wait <= 0) {
      clearInterval(resendTimer);
      sendOtpBtn.disabled = false;
      sendOtpBtn.textContent = "Resend reset code";
      return;
    }
    const secs = Math.ceil(wait / 1000);
    sendOtpBtn.disabled = true;
    sendOtpBtn.textContent = `Resend code in ${secs}s`;
  };
  update();
  resendTimer = setInterval(update, 500);
}

function switchRecoveryTab(tab) {
  hideAlert(recoveryAlert);
  const isEmail = tab === "email";
  tabEmail.classList.toggle("active", isEmail);
  tabEmail.setAttribute("aria-selected", String(isEmail));
  tabKey.classList.toggle("active", !isEmail);
  tabKey.setAttribute("aria-selected", String(!isEmail));
  emailResetPane.classList.toggle("hidden", !isEmail);
  keyResetPane.classList.toggle("hidden", isEmail);
}

function renderHeader() {
  if (reason === "guard") {
    lockTitle.textContent = "Extension guard active";
    lockSubtitle.textContent =
      "Enter your master password to temporarily unlock browser extension and reset pages.";
    animateCipherReveal(targetLabel, guardLabel, 420);
    enclaveStatusBadge.textContent = "Guard Locked";
    document.title = `Protected: ${guardLabel} — VaultGate`;
  } else if (reason === "admin") {
    lockTitle.textContent = "Unlock VaultGate settings";
    lockSubtitle.textContent = "Enter your master password to manage locked sites and encryption rules.";
    animateCipherReveal(targetLabel, "VaultGate Settings", 400);
    enclaveStatusBadge.textContent = "Admin Gate";
    document.title = "Settings Locked — VaultGate";
  } else {
    const display = pattern || getDisplayTarget(targetUrl);
    lockTitle.textContent = "This site is locked";
    lockSubtitle.textContent = "Verify your master key to decrypt access for this session.";
    animateCipherReveal(targetLabel, display, 460);
    enclaveStatusBadge.textContent = "Enclave Armed";
    document.title = `Locked: ${display} — VaultGate`;
  }
}

async function init() {
  renderHeader();
  bindStrengthMeter(otpNewPassword, otpStrengthBar, otpStrengthHint);
  bindStrengthMeter(keyNewPassword, keyStrengthBar, keyStrengthHint);

  const res = await send({ type: "GET_LOCK_CONTEXT" });
  if (!res.ok) return;

  const ctx = res.data;
  if (!ctx.setupComplete) {
    location.replace(chrome.runtime.getURL("options/options.html?welcome=1"));
    return;
  }

  if (ctx.authState?.lockedUntil > Date.now()) {
    startLockoutCountdown(ctx.authState.lockedUntil);
  }

  maskedEmailText.textContent = ctx.maskedEmail || "your recovery email";
  if (ctx.emailConfigured) {
    emailNotConfiguredBox.classList.add("hidden");
    emailConfiguredBox.classList.remove("hidden");
  } else {
    emailNotConfiguredBox.classList.remove("hidden");
    emailConfiguredBox.classList.add("hidden");
  }

  if (ctx.resetOtpMeta && ctx.resetOtpMeta.expiresAt > Date.now()) {
    otpResetForm.classList.remove("hidden");
    if (Date.now() - ctx.resetOtpMeta.lastSentAt < 60 * 1000) {
      startResendCooldown(ctx.resetOtpMeta.lastSentAt);
    } else {
      sendOtpBtn.textContent = "Resend reset code";
    }
  }
}

togglePasswordBtn.addEventListener("click", () => {
  const isPw = passwordInput.type === "password";
  passwordInput.type = isPw ? "text" : "password";
  togglePasswordBtn.setAttribute("aria-label", isPw ? "Hide password" : "Show password");
});

goBackBtn.addEventListener("click", () => {
  if (history.length > 1) {
    history.back();
  } else {
    window.close();
  }
});

unlockForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert(unlockAlert);
  const password = passwordInput.value;
  if (!password) return;

  unlockSubmitBtn.disabled = true;
  unlockSubmitText.textContent = "Deriving key…";
  setCardVisualState("verifying");
  enclaveStatusBadge.textContent = "Verifying Key";
  enclaveStatusBadge.className = "badge badge-cipher";

  const res = await send({
    type: "VERIFY_PASSWORD",
    password,
    intent: reason,
    ruleId,
    targetUrl
  });

  if (!res.ok) {
    if (res.lockedOut && res.lockedUntil) {
      triggerPulseClass(lockCard, "is-shaking", 440);
      startLockoutCountdown(res.lockedUntil);
    } else {
      setCardVisualState("error");
      triggerPulseClass(lockCard, "is-shaking", 440);
      enclaveStatusBadge.textContent = "Access Denied";
      enclaveStatusBadge.className = "badge badge-paused";
      unlockSubmitBtn.disabled = false;
      unlockSubmitText.textContent = "Authenticate & unlock";
      showAlert(unlockAlert, res.error || "Incorrect password.", "error");
      passwordInput.select();
      setTimeout(() => {
        if (!lockCard.classList.contains("is-verifying") && !lockCard.classList.contains("is-unlocked") && unlockSubmitBtn.disabled === false) {
          setCardVisualState(null);
          enclaveStatusBadge.textContent = reason === "guard" ? "Guard Locked" : reason === "admin" ? "Admin Gate" : "Enclave Armed";
          enclaveStatusBadge.className = "badge badge-active";
        }
      }, 1500);
    }
    return;
  }

  // Smooth hardware unlock transition
  setCardVisualState("unlocked");
  enclaveStatusBadge.textContent = "Access Granted";
  enclaveStatusBadge.className = "badge badge-active";
  unlockSubmitText.textContent = "Vault unlocked";

  const destination =
    reason === "admin"
      ? chrome.runtime.getURL("options/options.html")
      : res.redirectUrl && isSafeRedirectUrl(res.redirectUrl)
        ? res.redirectUrl
        : isSafeRedirectUrl(targetUrl)
          ? targetUrl
          : chrome.runtime.getURL("options/options.html");

  setTimeout(() => {
    lockCard.classList.add("is-exiting");
    setTimeout(() => {
      location.replace(destination);
    }, 240);
  }, 380);
});

forgotBtn.addEventListener("click", () => {
  setCardVisualState(null);
  unlockPanel.classList.add("hidden");
  recoveryPanel.classList.remove("hidden");
  hideAlert(recoveryAlert);
});

backToUnlockBtn.addEventListener("click", () => {
  recoveryPanel.classList.add("hidden");
  unlockPanel.classList.remove("hidden");
  hideAlert(recoveryAlert);
  passwordInput.focus();
});

tabEmail.addEventListener("click", () => switchRecoveryTab("email"));
tabKey.addEventListener("click", () => switchRecoveryTab("key"));

sendOtpBtn.addEventListener("click", async () => {
  hideAlert(recoveryAlert);
  sendOtpBtn.disabled = true;
  sendOtpBtn.textContent = "Sending encrypted code…";
  setCardVisualState("verifying");

  const res = await send({ type: "REQUEST_RESET_OTP" });
  setCardVisualState(null);

  if (!res.ok) {
    sendOtpBtn.disabled = false;
    sendOtpBtn.textContent = "Send reset code";
    showAlert(recoveryAlert, res.error || "Failed to send reset email.", "error");
    return;
  }

  otpResetForm.classList.remove("hidden");
  showAlert(
    recoveryAlert,
    `Reset code sent to ${res.maskedEmail}. It expires in 10 minutes.`,
    "success"
  );
  startResendCooldown(Date.now());
  otpInput.focus();
});

otpResetForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert(recoveryAlert);

  const otp = otpInput.value.replace(/\D/g, "");
  const newPassword = otpNewPassword.value;
  const confirm = otpConfirmPassword.value;

  if (otp.length !== 6) {
    showAlert(recoveryAlert, "Enter the 6-digit code sent to your email.", "error");
    return;
  }
  if (newPassword !== confirm) {
    showAlert(recoveryAlert, "Passwords do not match.", "error");
    return;
  }

  otpSubmitBtn.disabled = true;
  otpSubmitBtn.textContent = "Verifying…";
  setCardVisualState("verifying");

  const res = await send({
    type: "RESET_PASSWORD_WITH_OTP",
    otp,
    newPassword
  });

  otpSubmitBtn.disabled = false;
  otpSubmitBtn.textContent = "Verify code & reset password";

  if (!res.ok) {
    setCardVisualState("error");
    triggerPulseClass(lockCard, "is-shaking", 440);
    showAlert(recoveryAlert, res.error || "Could not reset password.", "error");
    return;
  }

  setCardVisualState("unlocked");
  latestRotatedKey = res.recoveryKey;
  recoveryPanel.classList.add("hidden");
  resetSuccessPanel.classList.remove("hidden");
  animateCipherReveal(rotatedRecoveryKey, latestRotatedKey, 650);
});

keyResetForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideAlert(recoveryAlert);

  const recoveryKey = recoveryKeyInput.value.trim();
  const newPassword = keyNewPassword.value;
  const confirm = keyConfirmPassword.value;

  if (!recoveryKey) {
    showAlert(recoveryAlert, "Enter your backup recovery key.", "error");
    return;
  }
  if (newPassword !== confirm) {
    showAlert(recoveryAlert, "Passwords do not match.", "error");
    return;
  }

  keySubmitBtn.disabled = true;
  keySubmitBtn.textContent = "Verifying key…";
  setCardVisualState("verifying");

  const res = await send({
    type: "RESET_PASSWORD_WITH_RECOVERY_KEY",
    recoveryKey,
    newPassword
  });

  keySubmitBtn.disabled = false;
  keySubmitBtn.textContent = "Reset password";

  if (!res.ok) {
    setCardVisualState("error");
    triggerPulseClass(lockCard, "is-shaking", 440);
    showAlert(recoveryAlert, res.error || "Invalid recovery key.", "error");
    return;
  }

  setCardVisualState("unlocked");
  latestRotatedKey = res.recoveryKey;
  recoveryPanel.classList.add("hidden");
  resetSuccessPanel.classList.remove("hidden");
  animateCipherReveal(rotatedRecoveryKey, latestRotatedKey, 650);
});

copyRotatedKeyBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(latestRotatedKey);
    copyRotatedKeyBtn.textContent = "Copied";
    setTimeout(() => {
      copyRotatedKeyBtn.textContent = "Copy key";
    }, 1800);
  } catch {
    copyRotatedKeyBtn.textContent = "Select & copy";
  }
});

downloadRotatedKeyBtn.addEventListener("click", () => {
  const content = [
    "VaultGate Backup Recovery Key",
    "=============================",
    `Key: ${latestRotatedKey}`,
    `Generated: ${new Date().toISOString()}`,
    "",
    "Keep this file in a safe, offline place.",
    "You can use this key to reset your VaultGate master password."
  ].join("\n");
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "vaultgate-recovery-key.txt";
  a.click();
  URL.revokeObjectURL(url);
});

continueAfterResetBtn.addEventListener("click", () => {
  location.replace(chrome.runtime.getURL("options/options.html"));
});

init();
