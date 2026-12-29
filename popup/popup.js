import { extractDomainFromUrl, findMatchingRule } from "../shared/url-matcher.js";

const statusBadge = document.getElementById("statusBadge");
const setupView = document.getElementById("setupView");
const mainView = document.getElementById("mainView");
const btnStartSetup = document.getElementById("btnStartSetup");
const guardNotice = document.getElementById("guardNotice");
const guardNoticeText = document.getElementById("guardNoticeText");
const btnRelockGuard = document.getElementById("btnRelockGuard");
const currentSiteCard = document.getElementById("currentSiteCard");
const currentSiteDomain = document.getElementById("currentSiteDomain");
const btnLockCurrent = document.getElementById("btnLockCurrent");
const currentSiteLockedTag = document.getElementById("currentSiteLockedTag");
const quickAddForm = document.getElementById("quickAddForm");
const quickAddInput = document.getElementById("quickAddInput");
const popupMessage = document.getElementById("popupMessage");
const ruleCount = document.getElementById("ruleCount");
const btnRelockAll = document.getElementById("btnRelockAll");
const btnOpenOptions = document.getElementById("btnOpenOptions");

let currentTab = null;
let currentDomain = null;
let guardTimer = null;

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

function showMessage(text, kind = "info") {
  popupMessage.textContent = text;
  popupMessage.className = `alert alert-${kind}`;
  popupMessage.classList.remove("hidden");
  clearTimeout(showMessage._timer);
  showMessage._timer = setTimeout(() => {
    popupMessage.classList.add("hidden");
  }, 3500);
}

function updateGuardCountdown(until) {
  clearInterval(guardTimer);
  const render = () => {
    const remaining = until - Date.now();
    if (remaining <= 0) {
      guardNotice.classList.add("hidden");
      clearInterval(guardTimer);
      loadPopup();
      return;
    }
    const mins = Math.floor(remaining / 60000);
    const secs = Math.floor((remaining % 60000) / 1000);
    guardNoticeText.textContent = `Extension guard paused (${mins}:${String(secs).padStart(2, "0")})`;
    guardNotice.classList.remove("hidden");
  };
  render();
  guardTimer = setInterval(render, 1000);
}

async function loadPopup() {
  const [statusRes, tabs] = await Promise.all([
    send({ type: "GET_STATUS" }),
    chrome.tabs.query({ active: true, currentWindow: true })
  ]);

  if (!statusRes.ok) {
    statusBadge.textContent = "Error";
    statusBadge.className = "badge badge-paused";
    return;
  }

  const data = statusRes.data;
  currentTab = tabs[0] || null;

  if (!data.setupComplete) {
    statusBadge.textContent = "Setup";
    statusBadge.className = "badge badge-paused";
    setupView.classList.remove("hidden");
    mainView.classList.add("hidden");
    return;
  }

  setupView.classList.add("hidden");
  mainView.classList.remove("hidden");

  if (data.guardUnlocked) {
    statusBadge.textContent = "Paused";
    statusBadge.className = "badge badge-paused";
    updateGuardCountdown(data.guardUnlockedUntil);
  } else if (!data.settings.enabled) {
    statusBadge.textContent = "Standby";
    statusBadge.className = "badge badge-paused";
    guardNotice.classList.add("hidden");
  } else {
    statusBadge.textContent = "Armed";
    statusBadge.className = "badge badge-active";
    guardNotice.classList.add("hidden");
  }

  const activeRulesCount = data.rules.filter((r) => r.enabled !== false).length;
  ruleCount.textContent = String(activeRulesCount);

  const tabUrl = currentTab?.url || "";
  currentDomain = extractDomainFromUrl(tabUrl);

  if (!currentDomain) {
    currentSiteDomain.textContent = tabUrl.startsWith("chrome://") ? "Browser enclave page" : "No website target";
    btnLockCurrent.classList.add("hidden");
    currentSiteLockedTag.classList.add("hidden");
    currentSiteCard.classList.remove("is-protected");
  } else {
    currentSiteDomain.textContent = currentDomain;
    const matched = findMatchingRule(tabUrl, data.rules);
    if (matched) {
      btnLockCurrent.classList.add("hidden");
      currentSiteLockedTag.classList.remove("hidden");
      currentSiteCard.classList.add("is-protected");
    } else {
      btnLockCurrent.classList.remove("hidden");
      currentSiteLockedTag.classList.add("hidden");
      currentSiteCard.classList.remove("is-protected");
    }
  }
}

btnStartSetup.addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("options/options.html?welcome=1") });
  window.close();
});

btnOpenOptions.addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
  window.close();
});

btnLockCurrent.addEventListener("click", async () => {
  if (!currentDomain) return;
  btnLockCurrent.disabled = true;
  btnLockCurrent.textContent = "Locking…";
  const res = await send({ type: "QUICK_LOCK_SITE", pattern: currentDomain, lockImmediately: true });
  btnLockCurrent.disabled = false;
  btnLockCurrent.textContent = "Lock site";
  if (!res.ok) {
    showMessage(res.error || "Could not lock site.", "error");
    return;
  }
  window.close();
});

quickAddForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const value = quickAddInput.value.trim();
  if (!value) return;
  const res = await send({ type: "QUICK_LOCK_SITE", pattern: value, lockImmediately: true });
  if (!res.ok) {
    showMessage(res.error || "Invalid domain or pattern.", "error");
    return;
  }
  quickAddInput.value = "";
  showMessage(
    res.alreadyExisted ? `${res.rule.pattern} is already encrypted.` : `Encrypted ${res.rule.pattern}`,
    "success"
  );
  await loadPopup();
});

btnRelockAll.addEventListener("click", async () => {
  await send({ type: "RELOCK_ALL" });
  showMessage("All active sessions locked.", "success");
  await loadPopup();
});

btnRelockGuard.addEventListener("click", async () => {
  await send({ type: "RELOCK_GUARD" });
  await loadPopup();
});

loadPopup();
