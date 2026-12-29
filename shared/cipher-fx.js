// VaultGate — Lightweight CSP-safe cipher reveal micro-animations

const CIPHER_GLYPHS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789#";

/**
 * Smoothly decodes text through cryptographic glyphs before locking onto finalText.
 * Uses textContent exclusively (XSS-safe). Respects prefers-reduced-motion.
 * @param {HTMLElement | null} el
 * @param {string} finalText
 * @param {number} [durationMs=520]
 */
export function animateCipherReveal(el, finalText, durationMs = 520) {
  if (!el) return;
  const target = String(finalText || "");
  if (
    !target ||
    (typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches)
  ) {
    el.textContent = target;
    return;
  }

  const start = performance.now();
  const len = target.length;

  function frame(now) {
    const progress = Math.min(1, (now - start) / durationMs);
    const settledCount = Math.floor(progress * len);
    let out = "";
    for (let i = 0; i < len; i++) {
      const ch = target[i];
      if (ch === "-" || ch === " " || ch === "." || ch === "/") {
        out += ch;
      } else if (i < settledCount) {
        out += ch;
      } else {
        out += CIPHER_GLYPHS[(Math.random() * CIPHER_GLYPHS.length) | 0];
      }
    }
    el.textContent = out;
    if (progress < 1) {
      requestAnimationFrame(frame);
    } else {
      el.textContent = target;
    }
  }

  requestAnimationFrame(frame);
}

/**
 * Briefly pulse an element's animation class cleanly (re-triggerable).
 * @param {HTMLElement | null} el
 * @param {string} className
 * @param {number} [durationMs=500]
 */
export function triggerPulseClass(el, className, durationMs = 500) {
  if (!el) return;
  el.classList.remove(className);
  // Force reflow so rapid retries replay smoothly
  void el.offsetWidth;
  el.classList.add(className);
  if (durationMs > 0) {
    clearTimeout(el[`_vg_${className}`]);
    el[`_vg_${className}`] = setTimeout(() => {
      el.classList.remove(className);
    }, durationMs);
  }
}
