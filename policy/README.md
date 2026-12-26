# Preventing Uninstall or Disable (OS-Level Policy)

## Why Extensions Alone Cannot Block Uninstall

Google Chrome intentionally prevents **any** extension from permanently blocking its own disable or uninstall buttons on an unmanaged profile. This browser security rule stops malware from locking itself into Chrome.

VaultGate gives you **two layers**:

1. **Layer 1 — In-browser Extension Guard (Built-in, active immediately)**
   - Redirects `chrome://extensions`, `chrome://settings/reset`, `chrome://flags`, `chrome://policy`, and optionally `chrome://settings/clearBrowserData` to the VaultGate master password screen.
   - Stops anyone casually borrowing your browser from disabling or removing VaultGate.
   - Can be temporarily paused for a few minutes by *you* after entering your password.

2. **Layer 2 — OS-Level Chrome Enterprise Policy (True anti-disable/anti-uninstall)**
   - Configured by your computer's **Administrator** account.
   - Chrome natively displays *"Installed by your organization"* and **disables the Remove and Disable buttons**.
   - Standard (non-admin) users cannot remove, disable, or override the policy.

> **Note about unpacked extensions:** Chrome's `ExtensionInstallForcelist` policy requires a packaged `.crx` with an `update_url` (either published as an unlisted Chrome Web Store extension, or served from your own update manifest XML on HTTPS/local server). It does not force-install raw unpacked folders.

## Applying the Policy

First, open **VaultGate Settings → Anti-uninstall** to copy your exact Extension ID (or find it in `chrome://extensions` with Developer Mode enabled).

### Windows
- **PowerShell (Recommended):** Open PowerShell as Administrator and run:
  ```powershell
  .\windows-install-policy.ps1 -ExtensionId "YOUR_EXTENSION_ID"
  ```
- **Registry file:** Edit `windows-lock.reg`, replace `REPLACE_WITH_EXTENSION_ID`, double-click it as Administrator, and confirm.

### macOS
1. Replace `REPLACE_WITH_EXTENSION_ID` in `macos-policy.plist`.
2. Install to Managed Preferences:
   ```bash
   sudo mkdir -p "/Library/Managed Preferences"
   sudo cp macos-policy.plist "/Library/Managed Preferences/com.google.Chrome.plist"
   sudo chown root:wheel "/Library/Managed Preferences/com.google.Chrome.plist"
   sudo chmod 644 "/Library/Managed Preferences/com.google.Chrome.plist"
   ```

### Linux
1. Replace `REPLACE_WITH_EXTENSION_ID` in `linux-policy.json`.
2. Install to Chrome's managed policy directory:
   ```bash
   sudo mkdir -p /etc/opt/chrome/policies/managed
   sudo cp linux-policy.json /etc/opt/chrome/policies/managed/vaultgate-policy.json
   sudo chmod 644 /etc/opt/chrome/policies/managed/vaultgate-policy.json
   ```

Restart Chrome and open `chrome://policy` to verify that `ExtensionInstallForcelist` and `ExtensionSettings` are loaded with status **OK**.
