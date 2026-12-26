// VaultGate — Email reset delivery providers (EmailJS REST API & Custom Webhook)

const EMAILJS_ENDPOINT = "https://api.emailjs.com/api/v1.0/email/send";

export function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(email || "").trim());
}

export function isEmailProviderConfigured(emailConfig) {
  if (!emailConfig || !emailConfig.provider || emailConfig.provider === "none") {
    return false;
  }
  if (emailConfig.provider === "emailjs") {
    const ej = emailConfig.emailjs || {};
    return Boolean(ej.serviceId?.trim() && ej.templateId?.trim() && ej.publicKey?.trim());
  }
  if (emailConfig.provider === "webhook") {
    const wh = emailConfig.webhook || {};
    try {
      const parsed = new URL(wh.url || "");
      return parsed.protocol === "https:" || (parsed.protocol === "http:" && (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1"));
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Send a 6-digit password reset code via the configured provider.
 * Throws a clear user-facing Error if unconfigured or delivery fails.
 *
 * @param {object} params
 * @param {object} params.emailConfig
 * @param {string} params.toEmail
 * @param {string} params.code
 * @param {number} [params.expiresInMinutes=10]
 * @param {boolean} [params.isTest=false]
 * @returns {Promise<{provider: string, status: number}>}
 */
export async function sendResetEmail({
  emailConfig,
  toEmail,
  code,
  expiresInMinutes = 10,
  isTest = false
}) {
  if (!isValidEmail(toEmail)) {
    throw new Error("Recovery email address is invalid.");
  }

  if (!isEmailProviderConfigured(emailConfig)) {
    throw new Error(
      "No email provider is configured yet. Open VaultGate Settings → Email Reset to connect EmailJS or a custom webhook, or use your backup Recovery Key."
    );
  }

  const subject = isTest
    ? "VaultGate — Test Password Reset Email"
    : "VaultGate — Your Password Reset Code";

  const timestamp = new Date().toISOString();

  if (emailConfig.provider === "emailjs") {
    const { serviceId, templateId, publicKey } = emailConfig.emailjs;
    const payload = {
      service_id: serviceId.trim(),
      template_id: templateId.trim(),
      user_id: publicKey.trim(),
      template_params: {
        to_email: toEmail.trim(),
        email: toEmail.trim(),
        reset_code: code,
        code,
        subject,
        app_name: "VaultGate",
        expires_minutes: String(expiresInMinutes),
        timestamp
      }
    };

    let response;
    try {
      response = await fetch(EMAILJS_ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
    } catch (err) {
      throw new Error(`Network error while contacting EmailJS: ${err.message || "Check your connection."}`);
    }

    if (!response.ok) {
      const detail = (await response.text().catch(() => "")).slice(0, 180);
      throw new Error(`EmailJS rejected the request (HTTP ${response.status})${detail ? `: ${detail}` : "."}`);
    }

    return { provider: "emailjs", status: response.status };
  }

  if (emailConfig.provider === "webhook") {
    const url = emailConfig.webhook.url.trim();
    const headers = { "Content-Type": "application/json" };
    if (emailConfig.webhook.authHeader && emailConfig.webhook.authHeader.trim()) {
      headers["Authorization"] = emailConfig.webhook.authHeader.trim();
    }

    let response;
    try {
      response = await fetch(url, {
        method: "POST",
        headers,
        body: JSON.stringify({
          to: toEmail.trim(),
          subject,
          code,
          appName: "VaultGate",
          expiresInMinutes,
          isTest,
          timestamp
        })
      });
    } catch (err) {
      throw new Error(`Network error calling webhook endpoint: ${err.message || "Verify host permission and URL."}`);
    }

    if (!response.ok) {
      const detail = (await response.text().catch(() => "")).slice(0, 180);
      throw new Error(`Webhook returned HTTP ${response.status}${detail ? `: ${detail}` : "."}`);
    }

    return { provider: "webhook", status: response.status };
  }

  throw new Error("Unsupported email provider selected.");
}
