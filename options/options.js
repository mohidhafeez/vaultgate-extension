import { evaluatePasswordStrength } from "../shared/crypto.js";
import { animateCipherReveal, triggerPulseClass } from "../shared/cipher-fx.js";

// Shells
const setupShell = document.getElementById("setupShell");
const gateShell = document.getElementById("gateShell");
const consoleShell = document.getElementById("consoleShell");

// Setup wizard
const setupCard = document.getElementById("setupCard");
const wizardStep1 = document.getElementById("wizardStep1");
const wizardStep2 = document.getElementById("wizardStep2");
const setupForm = document.getElementById("setupForm");
const setupPassword = document.getElementById("setupPassword");
const setupConfirmPassword = document.getElementById("setupConfirmPassword");
const setupEmail = document.getElementById("setupEmail");
const setupStrengthBar = document.getElementById("setupStrengthBar");
const setupStrengthHint = document.getElementById("setupStrengthHint");
const setupAlert = document.getElementById("setupAlert");
const setupSubmitBtn = document.getElementById("setupSubmitBtn");
const setupRecoveryKey = document.getElementById("setupRecoveryKey");
const copySetupKeyBtn = document.getElementById("copySetupKeyBtn");
const downloadSetupKeyBtn = document.getElementById("downloadSetupKeyBtn");
const confirmKeySaved = document.getElementById("confirmKeySaved");
const finishSetupBtn = document.getElementById("finishSetupBtn");

// Password gate
const gateCard = document.getElementById("gateCard");
const gateSeal = document.getElementById("gateSeal");
const gateForm = document.getElementById("gateForm");
const gatePassword = document.getElementById("gatePassword");
const gateAlert = document.getElementById("gateAlert");
const gateSubmitBtn = document.getElementById("gateSubmitBtn");
const gateForgotLink = document.getElementById("gateForgotLink");

// Console navigation & toast
const navItems = Array.from(document.querySelectorAll(".nav-item"));
const tabPanels = Array.from(document.querySelectorAll(".tab-panel"));
const lockConsoleBtn = document.getElementById("lockConsoleBtn");
const globalToast = document.getElementById("globalToast");

// Sites tab
const addRuleForm = document.getElementById("addRuleForm");
const newRulePattern = document.getElementById("newRulePattern");
const newRuleLabel = document.getElementById("newRuleLabel");
const ruleSearchInput = document.getElementById("ruleSearchInput");
const sitesSummary = document.getElementById("sitesSummary");
const rulesList = document.getElementById("rulesList");
const rulesEmpty = document.getElementById("rulesEmpty");
const relockAllTabsBtn = document.getElementById("relockAllTabsBtn");

// Protection tab
const optEnabled = document.getElementById("optEnabled");
const optUnlockDuration = document.getElementById("optUnlockDuration");
const optGuardMinutes = document.getElementById("optGuardMinutes");
const optAdminMinutes = document.getElementById("optAdminMinutes");
const optShowBadge = document.getElementById("optShowBadge");
const optGuardEnabled = document.getElementById("optGuardEnabled");
const guardExtensions = document.getElementById("guardExtensions");
const guardReset = document.getElementById("guardReset");
const guardFlags = document.getElementById("guardFlags");
const guardPolicy = document.getElementById("guardPolicy");
const guardClearData = document.getElementById("guardClearData");
const guardStatusLabel = document.getElementById("guardStatusLabel");
const pauseGuardBtn = document.getElementById("pauseGuardBtn");
const resumeGuardBtn = document.getElementById("resumeGuardBtn");
const saveProtectionBtn = document.getElementById("saveProtectionBtn");

// Email tab
const emailConfigBadge = document.getElementById("emailConfigBadge");
const recoveryEmailInput = document.getElementById("recoveryEmailInput");
const emailProviderSelect = document.getElementById("emailProviderSelect");
const emailjsFields = document.getElementById("emailjsFields");
const webhookFields = document.getElementById("webhookFields");
const ejServiceId = document.getElementById("ejServiceId");
const ejTemplateId = document.getElementById("ejTemplateId");
const ejPublicKey = document.getElementById("ejPublicKey");
const whUrl = document.getElementById("whUrl");
const whAuth = document.getElementById("whAuth");
const whAuthHint = document.getElementById("whAuthHint");
const emailAlert = document.getElementById("emailAlert");
const saveEmailBtn = document.getElementById("saveEmailBtn");
const testEmailBtn = document.getElementById("testEmailBtn");

// Policy tab
const extensionIdText = document.getElementById("extensionIdText");
const copyExtIdBtn = document.getElementById("copyExtIdBtn");
const policyTabs = Array.from(document.querySelectorAll(".policy-tab"));
const policyOutput = document.getElementById("policyOutput");
const copyPolicyBtn = document.getElementById("copyPolicyBtn");
const downloadPolicyBtn = document.getElementById("downloadPolicyBtn");

// Security tab
const changePwForm = document.getElementById("changePwForm");
const currentPwInput = document.getElementById("currentPwInput");
const newPwInput = document.getElementById("newPwInput");
const confirmNewPwInput = document.getElementById("confirmNewPwInput");
const changeStrengthBar = document.getElementById("changeStrengthBar");
const changeStrengthHint = document.getElementById("changeStrengthHint");
const changePwAlert = document.getElementById("changePwAlert");
const regenKeyForm = document.getElementById("regenKeyForm");
const regenKeyPwInput = document.getElementById("regenKeyPwInput");
const regenKeyResult = document.getElementById("regenKeyResult");
const regenKeyValue = document.getElementById("regenKeyValue");
const copyRegenKeyBtn = document.getElementById("copyRegenKeyBtn");
const downloadRegenKeyBtn = document.getElementById("downloadRegenKeyBtn");
const regenKeyAlert = document.getElementById("regenKeyAlert");

let appState = null;
let generatedSetupKey = "";
let generatedRegenKey = "";
let currentPolicyOs = "win-reg";
let guardTimer = null;
let gateLockoutTimer = null;

function send(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (res) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(res || { ok: false, error: "No response." });
    });
  });
}

function toast(text, isError = false) {
  globalToast.textContent = text;
  globalToast.className = isError ? "toast error" : "toast";
  globalToast.classList.remove("hidden");
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => {
    globalToast.classList.add("hidden");
  }, 3000);
}

function showInlineAlert(el, msg, kind = "error") {
  el.textContent = msg;
  el.className = `alert alert-${kind}`;
  el.classList.remove("hidden");
}

function hideInlineAlert(el) {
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

function downloadTextFile(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function downloadRecoveryKeyFile(key) {
  const content = [
    "VaultGate Backup Recovery Key",
    "=============================",
    `Key: ${key}`,
    `Generated: ${new Date().toISOString()}`,
    "",
    "Keep this file in a safe, offline place.",
    "You can use this key to reset your VaultGate master password."
  ].join("\n");
  downloadTextFile("vaultgate-recovery-key.txt", content);
}

function buildPolicyContent(extId, os) {
  const safeId = extId || "YOUR_EXTENSION_ID";
  if (os === "win-reg") {
    return {
      filename: "vaultgate-chrome-policy.reg",
      content: [
        "Windows Registry Editor Version 5.00",
        "",
        "; VaultGate — Force-install & prevent Disable/Remove in Chrome",
        "; Replace UPDATE_XML_URL with your CRX update manifest URL (or Chrome Web Store URL).",
        "",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist]",
        `"1"="${safeId};https://clients2.google.com/service/update2/crx"`,
        "",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionSettings\\" + safeId + "]",
        '"installation_mode"="force_installed"',
        '"update_url"="https://clients2.google.com/service/update2/crx"',
        '"toolbar_pin"="force_pinned"'
      ].join("\r\n")
    };
  }
  if (os === "win-ps") {
    return {
      filename: "vaultgate-install-policy.ps1",
      content: [
        "# Run PowerShell as Administrator",
        `$ExtensionId = "${safeId}"`,
        '$UpdateUrl = "https://clients2.google.com/service/update2/crx"',
        "",
        '$ForceListPath = "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist"',
        'New-Item -Path $ForceListPath -Force | Out-Null',
        'Set-ItemProperty -Path $ForceListPath -Name "1" -Value "$ExtensionId;$UpdateUrl"',
        "",
        `$SettingsPath = "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionSettings\\$ExtensionId"`,
        'New-Item -Path $SettingsPath -Force | Out-Null',
        'Set-ItemProperty -Path $SettingsPath -Name "installation_mode" -Value "force_installed"',
        'Set-ItemProperty -Path $SettingsPath -Name "update_url" -Value $UpdateUrl',
        'Set-ItemProperty -Path $SettingsPath -Name "toolbar_pin" -Value "force_pinned"',
        "",
        'Write-Host "VaultGate policy applied. Restart Chrome and check chrome://policy" -ForegroundColor Green'
      ].join("\n")
    };
  }
  if (os === "macos") {
    return {
      filename: "com.google.Chrome.plist",
      content: [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        "<dict>",
        "  <key>ExtensionInstallForcelist</key>",
        "  <array>",
        `    <string>${safeId};https://clients2.google.com/service/update2/crx</string>`,
        "  </array>",
        "  <key>ExtensionSettings</key>",
        "  <dict>",
        `    <key>${safeId}</key>`,
        "    <dict>",
        "      <key>installation_mode</key>",
        "      <string>force_installed</string>",
        "      <key>update_url</key>",
        "      <string>https://clients2.google.com/service/update2/crx</string>",
        "      <key>toolbar_pin</key>",
        "      <string>force_pinned</string>",
        "    </dict>",
        "  </dict>",
        "</dict>",
        "</plist>"
      ].join("\n")
    };
  }
  return {
    filename: "vaultgate-policy.json",
    content: JSON.stringify(
      {
        ExtensionInstallForcelist: [
          `${safeId};https://clients2.google.com/service/update2/crx`
        ],
        ExtensionSettings: {
          [safeId]: {
            installation_mode: "force_installed",
            update_url: "https://clients2.google.com/service/update2/crx",
            toolbar_pin: "force_pinned"
          }
        }
      },
      null,
      2
    )
  };
}

function renderPolicy() {
  const extId = appState?.extensionId || chrome.runtime.id;
  extensionIdText.textContent = extId;
  const generated = buildPolicyContent(extId, currentPolicyOs);
  policyOutput.value = generated.content;
}

function renderRules() {
  const filter = ruleSearchInput.value.trim().toLowerCase();
  const rules = appState.rules || [];
  const filtered = filter
    ? rules.filter(
        (r) =>
          r.pattern.toLowerCase().includes(filter) ||
          (r.label && r.label.toLowerCase().includes(filter))
      )
    : rules;

  const activeCount = rules.filter((r) => r.enabled !== false).length;
  sitesSummary.textContent = `${activeCount} active · ${rules.length} total`;

  rulesList.replaceChildren();
  if (filtered.length === 0) {
    rulesEmpty.classList.remove("hidden");
    return;
  }
  rulesEmpty.classList.add("hidden");

  filtered.forEach((rule, index) => {
    const row = document.createElement("div");
    row.className = "rule-row";
    row.style.animationDelay = `${Math.min(index * 32, 260)}ms`;

    const info = document.createElement("div");
    info.className = "rule-info";

    const patternEl = document.createElement("span");
    patternEl.className = rule.enabled === false ? "rule-pattern disabled" : "rule-pattern";
    patternEl.textContent = rule.pattern;
    info.appendChild(patternEl);

    if (rule.type && rule.type !== "domain") {
      const typeBadge = document.createElement("span");
      typeBadge.className = "badge badge-neutral";
      typeBadge.textContent = rule.type;
      info.appendChild(typeBadge);
    }

    if (rule.label) {
      const labelBadge = document.createElement("span");
      labelBadge.className = "badge badge-neutral";
      labelBadge.textContent = rule.label;
      info.appendChild(labelBadge);
    }

    const controls = document.createElement("div");
    controls.className = "rule-controls";

    const sw = document.createElement("label");
    sw.className = "switch";
    sw.title = rule.enabled === false ? "Enable rule" : "Disable rule";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = rule.enabled !== false;
    checkbox.addEventListener("change", async () => {
      const res = await send({ type: "TOGGLE_RULE", ruleId: rule.id, enabled: checkbox.checked });
      if (!res.ok) {
        toast(res.error || "Could not update rule.", true);
        await refreshAndRender();
        return;
      }
      appState.rules = res.rules;
      renderRules();
      toast(checkbox.checked ? `Locked ${rule.pattern}` : `Paused ${rule.pattern}`);
    });
    const track = document.createElement("span");
    track.className = "switch-track";
    sw.append(checkbox, track);

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger-outline btn-sm";
    delBtn.textContent = "Remove";
    delBtn.addEventListener("click", async () => {
      const res = await send({ type: "DELETE_RULE", ruleId: rule.id });
      if (!res.ok) {
        toast(res.error || "Could not delete rule.", true);
        await refreshAndRender();
        return;
      }
      appState.rules = res.rules;
      renderRules();
      toast(`Removed ${rule.pattern}`);
    });

    controls.append(sw, delBtn);
    row.append(info, controls);
    rulesList.appendChild(row);
  });
}

function renderGuardStatus() {
  clearInterval(guardTimer);
  const update = () => {
    const until = appState.guardUnlockedUntil || 0;
    const remaining = until - Date.now();
    if (remaining > 0) {
      const mins = Math.floor(remaining / 60000);
      const secs = Math.floor((remaining % 60000) / 1000);
      guardStatusLabel.textContent = `Extension guard paused for ${mins}:${String(secs).padStart(2, "0")}.`;
      pauseGuardBtn.classList.add("hidden");
      resumeGuardBtn.classList.remove("hidden");
    } else {
      guardStatusLabel.textContent = appState.settings.guard.enabled
        ? "Guard is active and protecting browser pages."
        : "Guard is turned off.";
      pauseGuardBtn.classList.toggle("hidden", !appState.settings.guard.enabled);
      resumeGuardBtn.classList.add("hidden");
      clearInterval(guardTimer);
    }
  };
  update();
  if (appState.guardUnlockedUntil > Date.now()) {
    guardTimer = setInterval(update, 1000);
  }
}

function updateEmailProviderUi() {
  const provider = emailProviderSelect.value;
  emailjsFields.classList.toggle("hidden", provider !== "emailjs");
  webhookFields.classList.toggle("hidden", provider !== "webhook");
}

function renderConsoleData() {
  renderRules();

  // Protection tab
  const s = appState.settings;
  optEnabled.checked = s.enabled;
  optUnlockDuration.value = String(s.unlockDurationMinutes);
  optGuardMinutes.value = String(s.guardUnlockMinutes);
  optAdminMinutes.value = String(s.adminSessionMinutes);
  optShowBadge.checked = s.showBadge;
  optGuardEnabled.checked = s.guard.enabled;
  guardExtensions.checked = s.guard.extensions !== false;
  guardReset.checked = s.guard.reset !== false;
  guardFlags.checked = s.guard.flags !== false;
  guardPolicy.checked = s.guard.policy !== false;
  guardClearData.checked = Boolean(s.guard.clearData);
  renderGuardStatus();

  // Email tab
  recoveryEmailInput.value = appState.recoveryEmail || "";
  emailProviderSelect.value = appState.emailConfig.provider || "none";
  ejServiceId.value = appState.emailConfig.emailjs.serviceId || "";
  ejTemplateId.value = appState.emailConfig.emailjs.templateId || "";
  ejPublicKey.value = appState.emailConfig.emailjs.publicKey || "";
  whUrl.value = appState.emailConfig.webhook.url || "";
  whAuth.value = "";
  whAuthHint.textContent = appState.emailConfig.webhook.hasAuthHeader
    ? "An Authorization header is already saved. Leave blank to keep it."
    : "Optional secret header sent to your relay server.";
  emailConfigBadge.textContent = appState.emailConfigured ? "Configured" : "Not configured";
  emailConfigBadge.className = appState.emailConfigured ? "badge badge-active" : "badge badge-paused";
  updateEmailProviderUi();

  // Policy tab
  renderPolicy();
}

function startGateLockout(lockedUntil) {
  clearInterval(gateLockoutTimer);
  const tick = () => {
    const remaining = lockedUntil - Date.now();
    if (remaining <= 0) {
      clearInterval(gateLockoutTimer);
      gatePassword.disabled = false;
      gateSubmitBtn.disabled = false;
      gateSubmitBtn.textContent = "Authenticate & unlock";
      gateCard?.classList.remove("is-error");
      gateSeal?.classList.remove("is-error");
      hideInlineAlert(gateAlert);
      return;
    }
    const secs = Math.ceil(remaining / 1000);
    gatePassword.disabled = true;
    gateSubmitBtn.disabled = true;
    gateSubmitBtn.textContent = `Locked (${secs}s)`;
    showInlineAlert(gateAlert, `Too many failed attempts. Try again in ${secs}s.`, "error");
  };
  tick();
  gateLockoutTimer = setInterval(tick, 500);
}

async function refreshAndRender() {
  const res = await send({ type: "GET_STATUS" });
  if (!res.ok) return;
  appState = res.data;

  if (!appState.setupComplete) {
    setupShell.classList.remove("hidden");
    gateShell.classList.add("hidden");
    consoleShell.classList.add("hidden");
    return;
  }

  if (!appState.adminUnlocked) {
    setupShell.classList.add("hidden");
    gateShell.classList.remove("hidden");
    consoleShell.classList.add("hidden");
    gateForgotLink.href = chrome.runtime.getURL("lock/lock.html?reason=admin");
    if (appState.authState?.lockedUntil > Date.now()) {
      startGateLockout(appState.authState.lockedUntil);
    }
    return;
  }

  setupShell.classList.add("hidden");
  gateShell.classList.add("hidden");
  consoleShell.classList.remove("hidden");
  renderConsoleData();
}

function switchTab(tabId) {
  for (const item of navItems) {
    item.classList.toggle("active", item.dataset.tab === tabId);
  }
  for (const panel of tabPanels) {
    panel.classList.toggle("hidden", panel.id !== `tab-${tabId}`);
  }
}

// --- Bindings ---
bindStrengthMeter(setupPassword, setupStrengthBar, setupStrengthHint);
bindStrengthMeter(newPwInput, changeStrengthBar, changeStrengthHint);

setupForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideInlineAlert(setupAlert);
  const password = setupPassword.value;
  const confirm = setupConfirmPassword.value;
  const recoveryEmail = setupEmail.value.trim();

  if (password !== confirm) {
    showInlineAlert(setupAlert, "Passwords do not match.", "error");
    return;
  }

  setupSubmitBtn.disabled = true;
  setupSubmitBtn.textContent = "Deriving key…";
  setupCard?.classList.add("is-verifying");

  const res = await send({
    type: "COMPLETE_SETUP",
    password,
    recoveryEmail
  });

  setupCard?.classList.remove("is-verifying");
  setupSubmitBtn.disabled = false;
  setupSubmitBtn.textContent = "Create vault & generate recovery key";

  if (!res.ok) {
    triggerPulseClass(setupCard, "is-shaking", 440);
    showInlineAlert(setupAlert, res.error || "Could not complete setup.", "error");
    return;
  }

  generatedSetupKey = res.recoveryKey;
  wizardStep1.classList.add("hidden");
  wizardStep2.classList.remove("hidden");
  animateCipherReveal(setupRecoveryKey, generatedSetupKey, 680);
});

copySetupKeyBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(generatedSetupKey);
    copySetupKeyBtn.textContent = "Copied";
    setTimeout(() => (copySetupKeyBtn.textContent = "Copy key"), 1800);
  } catch {
    copySetupKeyBtn.textContent = "Select & copy";
  }
});

downloadSetupKeyBtn.addEventListener("click", () => {
  downloadRecoveryKeyFile(generatedSetupKey);
});

confirmKeySaved.addEventListener("change", () => {
  finishSetupBtn.disabled = !confirmKeySaved.checked;
});

finishSetupBtn.addEventListener("click", async () => {
  await refreshAndRender();
  toast("VaultGate is ready.");
});

gateForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideInlineAlert(gateAlert);
  gateSubmitBtn.disabled = true;
  gateSubmitBtn.textContent = "Deriving key…";
  gateCard?.classList.remove("is-error", "is-unlocked");
  gateSeal?.classList.remove("is-error", "is-unlocked");
  gateCard?.classList.add("is-verifying");
  gateSeal?.classList.add("is-verifying");

  const res = await send({
    type: "VERIFY_PASSWORD",
    intent: "admin",
    password: gatePassword.value
  });

  gateCard?.classList.remove("is-verifying");
  gateSeal?.classList.remove("is-verifying");

  if (!res.ok) {
    gateCard?.classList.add("is-error");
    gateSeal?.classList.add("is-error");
    triggerPulseClass(gateCard, "is-shaking", 440);
    if (res.lockedOut && res.lockedUntil) {
      startGateLockout(res.lockedUntil);
    } else {
      gateSubmitBtn.disabled = false;
      gateSubmitBtn.textContent = "Authenticate & unlock";
      showInlineAlert(gateAlert, res.error || "Incorrect password.", "error");
      gatePassword.select();
    }
    return;
  }

  gatePassword.value = "";
  gateSeal?.classList.add("is-unlocked");
  gateSubmitBtn.textContent = "Access granted";
  setTimeout(async () => {
    gateSubmitBtn.disabled = false;
    gateSubmitBtn.textContent = "Authenticate & unlock";
    gateSeal?.classList.remove("is-unlocked");
    gateCard?.classList.remove("is-error");
    await refreshAndRender();
  }, 360);
});

for (const item of navItems) {
  item.addEventListener("click", () => switchTab(item.dataset.tab));
}

lockConsoleBtn.addEventListener("click", async () => {
  await send({ type: "LOCK_ADMIN" });
  await refreshAndRender();
});

addRuleForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const pattern = newRulePattern.value.trim();
  const label = newRuleLabel.value.trim();
  if (!pattern) return;

  const res = await send({
    type: "QUICK_LOCK_SITE",
    pattern,
    label,
    lockImmediately: true
  });
  if (!res.ok) {
    toast(res.error || "Invalid domain or pattern.", true);
    return;
  }
  newRulePattern.value = "";
  newRuleLabel.value = "";
  await refreshAndRender();
  toast(res.alreadyExisted ? `${res.rule.pattern} is already in your list.` : `Locked ${res.rule.pattern}`);
});

ruleSearchInput.addEventListener("input", () => {
  if (appState) renderRules();
});

relockAllTabsBtn.addEventListener("click", async () => {
  await send({ type: "RELOCK_ALL" });
  toast("All temporary unlocks cleared.");
  await refreshAndRender();
});

saveProtectionBtn.addEventListener("click", async () => {
  const durationRaw = optUnlockDuration.value;
  const res = await send({
    type: "SAVE_SETTINGS",
    settings: {
      enabled: optEnabled.checked,
      unlockDurationMinutes: durationRaw === "session" || durationRaw === "tab" ? durationRaw : Number(durationRaw),
      guardUnlockMinutes: Number(optGuardMinutes.value),
      adminSessionMinutes: Number(optAdminMinutes.value),
      showBadge: optShowBadge.checked,
      guard: {
        enabled: optGuardEnabled.checked,
        extensions: guardExtensions.checked,
        reset: guardReset.checked,
        flags: guardFlags.checked,
        policy: guardPolicy.checked,
        clearData: guardClearData.checked
      }
    }
  });
  if (!res.ok) {
    toast(res.error || "Could not save settings.", true);
    await refreshAndRender();
    return;
  }
  await refreshAndRender();
  toast("Protection settings saved.");
});

pauseGuardBtn.addEventListener("click", async () => {
  const res = await send({ type: "PAUSE_GUARD_TEMP" });
  if (!res.ok) {
    toast(res.error || "Could not pause guard.", true);
    return;
  }
  appState.guardUnlockedUntil = res.guardUnlockedUntil;
  renderGuardStatus();
  toast("Extension guard temporarily paused.");
});

resumeGuardBtn.addEventListener("click", async () => {
  await send({ type: "RELOCK_GUARD" });
  appState.guardUnlockedUntil = 0;
  renderGuardStatus();
  toast("Extension guard re-enabled.");
});

emailProviderSelect.addEventListener("change", updateEmailProviderUi);

async function ensureWebhookOriginPermission(urlStr) {
  let origin;
  try {
    const parsed = new URL(urlStr);
    origin = `${parsed.origin}/*`;
  } catch {
    return false;
  }
  return new Promise((resolve) => {
    chrome.permissions.contains({ origins: [origin] }, (has) => {
      if (has) return resolve(true);
      chrome.permissions.request({ origins: [origin] }, (granted) => {
        resolve(Boolean(granted));
      });
    });
  });
}

saveEmailBtn.addEventListener("click", async () => {
  hideInlineAlert(emailAlert);
  const provider = emailProviderSelect.value;
  const recoveryEmail = recoveryEmailInput.value.trim();

  if (provider === "webhook") {
    const urlStr = whUrl.value.trim();
    if (!urlStr) {
      showInlineAlert(emailAlert, "Enter a webhook URL.", "error");
      return;
    }
    const granted = await ensureWebhookOriginPermission(urlStr);
    if (!granted) {
      showInlineAlert(
        emailAlert,
        "Host permission is required to send POST requests to your webhook URL.",
        "error"
      );
      return;
    }
  }

  const res = await send({
    type: "SAVE_EMAIL_CONFIG",
    recoveryEmail,
    emailConfig: {
      provider,
      emailjs: {
        serviceId: ejServiceId.value.trim(),
        templateId: ejTemplateId.value.trim(),
        publicKey: ejPublicKey.value.trim()
      },
      webhook: {
        url: whUrl.value.trim(),
        authHeader: whAuth.value.trim(),
        keepExistingAuthHeader: !whAuth.value.trim() && appState.emailConfig.webhook.hasAuthHeader
      }
    }
  });

  if (!res.ok) {
    showInlineAlert(emailAlert, res.error || "Could not save email config.", "error");
    return;
  }

  await refreshAndRender();
  showInlineAlert(emailAlert, "Email settings saved.", "success");
});

testEmailBtn.addEventListener("click", async () => {
  hideInlineAlert(emailAlert);
  testEmailBtn.disabled = true;
  testEmailBtn.textContent = "Sending…";

  const res = await send({ type: "SEND_TEST_EMAIL" });
  testEmailBtn.disabled = false;
  testEmailBtn.textContent = "Send test email";

  if (!res.ok) {
    showInlineAlert(emailAlert, res.error || "Test email failed.", "error");
    return;
  }
  showInlineAlert(emailAlert, `Test reset email sent to ${res.sentTo}. Check your inbox.`, "success");
});

copyExtIdBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(extensionIdText.textContent);
    toast("Extension ID copied.");
  } catch {
    toast("Could not copy automatically.", true);
  }
});

for (const btn of policyTabs) {
  btn.addEventListener("click", () => {
    currentPolicyOs = btn.dataset.os;
    for (const b of policyTabs) b.classList.toggle("active", b === btn);
    renderPolicy();
  });
}

copyPolicyBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(policyOutput.value);
    toast("Policy config copied.");
  } catch {
    toast("Select the text and press Ctrl/Cmd+C.", true);
  }
});

downloadPolicyBtn.addEventListener("click", () => {
  const { filename, content } = buildPolicyContent(appState?.extensionId || chrome.runtime.id, currentPolicyOs);
  downloadTextFile(filename, content);
});

changePwForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideInlineAlert(changePwAlert);

  if (newPwInput.value !== confirmNewPwInput.value) {
    showInlineAlert(changePwAlert, "New passwords do not match.", "error");
    return;
  }

  const res = await send({
    type: "CHANGE_PASSWORD",
    currentPassword: currentPwInput.value,
    newPassword: newPwInput.value
  });

  if (!res.ok) {
    showInlineAlert(changePwAlert, res.error || "Could not update password.", "error");
    return;
  }

  currentPwInput.value = "";
  newPwInput.value = "";
  confirmNewPwInput.value = "";
  changeStrengthBar.dataset.score = "0";
  showInlineAlert(changePwAlert, "Master password updated and all site unlocks cleared.", "success");
});

regenKeyForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideInlineAlert(regenKeyAlert);

  const res = await send({
    type: "REGENERATE_RECOVERY_KEY",
    currentPassword: regenKeyPwInput.value
  });
  if (!res.ok) {
    showInlineAlert(regenKeyAlert, res.error || "Could not regenerate key.", "error");
    return;
  }

  regenKeyPwInput.value = "";
  generatedRegenKey = res.recoveryKey;
  regenKeyResult.classList.remove("hidden");
  animateCipherReveal(regenKeyValue, generatedRegenKey, 650);
  showInlineAlert(regenKeyAlert, "New recovery key generated. Save it now.", "success");
});

copyRegenKeyBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(generatedRegenKey);
    toast("Recovery key copied.");
  } catch {
    toast("Select the key to copy.", true);
  }
});

downloadRegenKeyBtn.addEventListener("click", () => {
  downloadRecoveryKeyFile(generatedRegenKey);
});

refreshAndRender();
