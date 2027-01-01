// Optional self-hosted email reset relay for VaultGate (zero npm dependencies, Node.js 18+)
// Forward POST JSON from VaultGate's "Custom Webhook" email provider to Resend (https://resend.com).
//
// Usage:
//   RESEND_API_KEY="re_..." RELAY_TOKEN="your-shared-secret" FROM_EMAIL="VaultGate <noreply@yourdomain.com>" node email-relay.js
//
// Then in VaultGate Settings -> Email Reset:
//   Provider: Custom HTTPS Webhook
//   Webhook URL: http://localhost:8787/send-reset  (or your deployed HTTPS URL)
//   Authorization header: Bearer your-shared-secret

import http from "node:http";
import crypto from "node:crypto";

const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT || 8787);
const RELAY_TOKEN = process.env.RELAY_TOKEN || "";
const RESEND_API_KEY = process.env.RESEND_API_KEY || "";
const FROM_EMAIL = process.env.FROM_EMAIL || "VaultGate <onboarding@resend.dev>";

if (!RELAY_TOKEN) {
  console.error("Error: RELAY_TOKEN must be set to prevent unauthenticated relay access.");
  process.exit(1);
}

if (!RESEND_API_KEY) {
  console.warn("Warning: RESEND_API_KEY is not set. Requests will fail until configured.");
}

function isAuthorized(authHeader) {
  const expected = Buffer.from(`Bearer ${RELAY_TOKEN}`);
  const actual = Buffer.from(String(authHeader || ""));
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

function json(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

const server = http.createServer(async (req, res) => {
  if (req.method !== "POST" || req.url !== "/send-reset") {
    return json(res, 404, { error: "Not found" });
  }

  if (!isAuthorized(req.headers.authorization)) {
    return json(res, 401, { error: "Unauthorized" });
  }

  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 16_384) {
      return json(res, 413, { error: "Payload too large" });
    }
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return json(res, 400, { error: "Invalid JSON" });
  }

  const { to, code, subject, expiresInMinutes = 10, isTest = false } = payload;
  if (!to || !code) {
    return json(res, 400, { error: "Missing required fields: to, code" });
  }

  let resendRes;
  try {
    resendRes = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${RESEND_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: FROM_EMAIL,
        to: [to],
        subject: subject || "VaultGate — Your Password Reset Code",
        text: [
          isTest ? "This is a test email from VaultGate." : "Your VaultGate password reset code is:",
          "",
          `    ${code}`,
          "",
          `This code expires in ${expiresInMinutes} minutes.`,
          "If you did not request this, you can safely ignore this email."
        ].join("\n")
      })
    });
  } catch (err) {
    return json(res, 502, { error: `Resend request failed: ${err.message || "Network error"}` });
  }

  if (!resendRes.ok) {
    const errText = await resendRes.text().catch(() => "");
    return json(res, 502, { error: `Resend API error (${resendRes.status}): ${errText}` });
  }

  return json(res, 200, { ok: true });
});

server.listen(PORT, HOST, () => {
  console.log(`VaultGate email relay listening on http://${HOST}:${PORT}/send-reset`);
});
