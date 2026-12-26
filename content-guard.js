// VaultGate — Lightweight document_start guard for instant checks after service-worker wakeups
(() => {
  if (window.top !== window.self) return;

  let lastChecked = "";

  function checkCurrentUrl() {
    const href = location.href;
    if (!href || href === lastChecked) return;
    lastChecked = href;

    try {
      chrome.runtime.sendMessage({ type: "CHECK_URL", url: href }, (res) => {
        if (chrome.runtime.lastError) return;
        if (res && res.locked) {
          // Immediately obscure content while the background tab redirect finishes
          if (document.documentElement) {
            document.documentElement.style.visibility = "hidden";
          }
        }
      });
    } catch {
      // Extension context may be invalidated after reload/update
    }
  }

  checkCurrentUrl();

  window.addEventListener("popstate", checkCurrentUrl, true);
  window.addEventListener("hashchange", checkCurrentUrl, true);
})();
