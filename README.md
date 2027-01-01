# VaultGate — Website Lock Chrome Extension

A Manifest V3 Chrome extension that locks any website behind a password, supports real email OTP password resets and offline backup recovery keys, and provides two-layer protection against unauthorized disabling or removal.

## Features

- **Lock any website** — Add domain rules (automatically matches `www.` and subdomains), path prefix rules (`github.com/settings`), or wildcards (`*.reddit.com/*`), or right-click any page → **Lock this website with VaultGate**.
- **Strong local password security** — Passwords, OTP codes, and recovery keys are hashed with `PBKDF2-HMAC-SHA256` (150,000 iterations, random 16-byte salt) and compared in constant time. Never stored in plaintext.
- **Brute-force cooldown** — Repeated incorrect attempts trigger progressive lockout timers persisted in `chrome.storage.local`.
- **Flexible unlock durations** — Unlock per site for 5, 15, 30, or 60 minutes, until the browser closes, or until the tab closes. One-click **Lock all now** clears all sessions immediately.
- **Forgot password recovery**
  - **Email 6-digit verification code** via [EmailJS](https://www.emailjs.com/) (free, no backend required) or a custom HTTPS webhook (`server-example/email-relay.js` included).
  - **Backup recovery key** (`VG-XXXX-XXXX-XXXX-XXXX`) generated during setup and rotated on every reset so you always have an offline fallback.
- **Two-layer anti-disable / anti-uninstall protection**
  - **Layer 1 (built-in):** Active guard redirects `chrome://extensions`, `chrome://settings/reset`, `chrome://flags`, `chrome://policy`, and optionally `chrome://settings/clearBrowserData` to the VaultGate password screen.
  - **Layer 2 (OS admin):** Ready-to-use Chrome Enterprise Policy templates (`policy/`) and an interactive policy generator inside **Settings → Anti-uninstall** so Chrome natively greys out the Disable and Remove buttons for non-admin users.

## Quick Start (Load Unpacked in Chrome)

1. Open Chrome and navigate to `chrome://extensions`.
2. Toggle **Developer mode** ON (top right).
3. Click **Load unpacked**.
4. Select the `vaultgate-extension` folder.
5. VaultGate will automatically open the **Setup Wizard** — create your master password, enter your recovery email, and save your backup recovery key.

## Setting Up Email Password Reset (EmailJS)

Because pure client-side browser extensions cannot open raw SMTP connections, VaultGate uses **EmailJS** (browser-friendly REST API) or your own **HTTPS webhook**.

1. Create a free account at `https://www.emailjs.com/`.
2. Add an email service (e.g., Gmail or Outlook) and copy your **Service ID**.
3. Create an email template with these variables:
   - Recipient (`To Email`): `{{to_email}}`
   - Subject: `{{subject}}`
   - Body: `Your VaultGate password reset code is {{reset_code}}. It expires in {{expires_minutes}} minutes.`
4. Copy the **Template ID** and your **Public Key** (from Account → General).
5. Open **VaultGate Settings → Email reset**, select **EmailJS REST API**, paste the three values, save, and click **Send test email**.

For self-hosted delivery instead of EmailJS, run `server-example/email-relay.js` (Node.js 18+) with `RESEND_API_KEY` and a required `RELAY_TOKEN`, then select **Custom HTTPS Webhook** in Settings.

## Important Security Honesty Note

No Chrome extension can completely stop a user with **administrator privileges on the OS** from launching Chrome with `--disable-extensions`, using another browser, or editing Chrome's files.
- VaultGate's **in-browser guard** stops casual tampering inside Chrome immediately.
- Applying the **OS Enterprise Policy** in `policy/` (as Administrator while other users use a standard OS account) is Google Chrome's official mechanism to grey out **Disable** and **Remove** permanently.

See [policy/README.md](policy/README.md) for Windows, macOS, and Linux setup commands.

## Project Structure

```
vaultgate-extension/
├── manifest.json                 # Manifest V3 config (zero web_accessible_resources)
├── background.js                 # Service worker: auth, navigation & chrome:// guard, OTP reset
├── content-guard.js              # Lightweight document_start check to avoid content flash
├── shared/
│   ├── crypto.js                 # PBKDF2-SHA256, OTP, recovery key, strength checker
│   ├── storage.js                # Local & trusted-only session storage helpers
│   ├── url-matcher.js            # Domain, path, wildcard & internal page matchers
│   ├── email.js                  # EmailJS REST API & custom webhook sender
│   ├── cipher-fx.js              # Lightweight CSP-safe cipher reveal animations
│   └── styles.css                # Obsidian cryptographic enclave design system
├── popup/                        # Toolbar quick-lock popup
├── lock/                         # Full-page password & recovery gate
├── options/                      # Setup wizard, site list, email, policy generator, security
├── policy/                       # Windows (.reg/.ps1), macOS (.plist), Linux (.json) policies
├── server-example/email-relay.js # Optional zero-dependency Node.js email relay
├── icons/                        # 16/32/48/128 PNG icons
└── LICENSE                       # MIT License
```

## License

Released under the [MIT License](LICENSE).
