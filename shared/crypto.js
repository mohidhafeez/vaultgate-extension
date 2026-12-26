// VaultGate — Web Crypto helpers (PBKDF2-SHA256, OTP, Recovery Key, constant-time compare)

const PBKDF2_ITERATIONS = 150000;
const KEY_LENGTH_BITS = 256;
const SALT_LENGTH_BYTES = 16;

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Hash a secret (password, OTP, or recovery key) with PBKDF2-HMAC-SHA256.
 * @param {string} secret
 * @param {number} [iterations]
 * @returns {Promise<{hash: string, salt: string, iterations: number, algo: string}>}
 */
export async function hashSecret(secret, iterations = PBKDF2_ITERATIONS) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH_BYTES));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    keyMaterial,
    KEY_LENGTH_BITS
  );
  return {
    algo: "PBKDF2-SHA256",
    iterations,
    salt: bytesToBase64(salt),
    hash: bytesToBase64(new Uint8Array(derived))
  };
}

/**
 * Verify a candidate secret against a stored PBKDF2 hash record.
 * @param {string} candidate
 * @param {{hash: string, salt: string, iterations: number} | null | undefined} record
 * @returns {Promise<boolean>}
 */
export async function verifySecret(candidate, record) {
  if (!candidate || !record || !record.hash || !record.salt || !record.iterations) {
    return false;
  }
  const enc = new TextEncoder();
  const salt = base64ToBytes(record.salt);
  const expected = base64ToBytes(record.hash);
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(candidate),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: record.iterations,
      hash: "SHA-256"
    },
    keyMaterial,
    KEY_LENGTH_BITS
  );
  return constantTimeEqual(new Uint8Array(derived), expected);
}

/**
 * Generate a cryptographically random 6-digit OTP code (unbiased rejection sampling).
 * @returns {string}
 */
export function generateOtpCode() {
  const buf = new Uint32Array(1);
  const maxUnbiased = Math.floor(0xffffffff / 1000000) * 1000000;
  let value;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= maxUnbiased);
  return String(value % 1000000).padStart(6, "0");
}

/**
 * Generate a human-readable backup recovery key: VG-XXXX-XXXX-XXXX-XXXX
 * Uses an unambiguous alphabet (omits O, 0, I, 1, L).
 * @returns {string}
 */
export function generateRecoveryKey() {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const groups = [];
  for (let g = 0; g < 4; g++) {
    let chunk = "";
    for (let i = 0; i < 4; i++) {
      chunk += alphabet[bytes[g * 4 + i] % alphabet.length];
    }
    groups.push(chunk);
  }
  return `VG-${groups.join("-")}`;
}

/**
 * Normalize user-entered recovery key (trim, uppercase, collapse whitespace).
 * @param {string} raw
 * @returns {string}
 */
export function normalizeRecoveryKey(raw) {
  return String(raw || "")
    .trim()
    .toUpperCase()
    .replace(/\s+/g, "")
    .replace(/–|—/g, "-");
}

/**
 * Evaluate password strength on a 0-4 scale with concise label & feedback.
 * @param {string} password
 * @returns {{score: number, label: string, valid: boolean, hint: string}}
 */
export function evaluatePasswordStrength(password) {
  const pw = String(password || "");
  if (pw.length < 8) {
    return { score: 0, label: "Too short", valid: false, hint: "Use at least 8 characters." };
  }
  let score = 1;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score++;
  else if (/\d/.test(pw) || /[^A-Za-z0-9]/.test(pw)) score = Math.max(score, 2);

  const clamped = Math.min(score, 4);
  const labels = ["Too short", "Weak", "Fair", "Strong", "Very strong"];
  const hints = [
    "Use at least 8 characters.",
    "Add uppercase letters, numbers, or symbols.",
    "Good start. Mix in more length or symbols.",
    "Strong password ready for use.",
    "Excellent passphrase strength."
  ];
  return {
    score: clamped,
    label: labels[clamped],
    valid: true,
    hint: hints[clamped]
  };
}

/**
 * Mask an email address for display on the lock screen (e.g., m***a@example.com).
 * @param {string} email
 * @returns {string}
 */
export function maskEmail(email) {
  const trimmed = String(email || "").trim();
  const at = trimmed.indexOf("@");
  if (at <= 0) return "configured email";
  const local = trimmed.slice(0, at);
  const domain = trimmed.slice(at);
  if (local.length <= 2) {
    return `${local[0]}***${domain}`;
  }
  return `${local[0]}${"*".repeat(Math.min(local.length - 2, 4))}${local[local.length - 1]}${domain}`;
}
