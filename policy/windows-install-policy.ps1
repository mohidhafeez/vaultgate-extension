param(
  [Parameter(Mandatory = $true)]
  [string]$ExtensionId,

  [string]$UpdateUrl = "https://clients2.google.com/service/update2/crx"
)

# Must be run from an elevated (Administrator) PowerShell prompt.
$ErrorActionPreference = "Stop"

$ForceListPath = "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist"
$SettingsPath  = "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionSettings\$ExtensionId"

if (-not (Test-Path $ForceListPath)) {
  New-Item -Path $ForceListPath -Force | Out-Null
}
if (-not (Test-Path $SettingsPath)) {
  New-Item -Path $SettingsPath -Force | Out-Null
}

Set-ItemProperty -Path $ForceListPath -Name "1" -Value "$ExtensionId;$UpdateUrl"
Set-ItemProperty -Path $SettingsPath  -Name "installation_mode" -Value "force_installed"
Set-ItemProperty -Path $SettingsPath  -Name "update_url" -Value $UpdateUrl
Set-ItemProperty -Path $SettingsPath  -Name "toolbar_pin" -Value "force_pinned"

Write-Host "Applied VaultGate Chrome policy for Extension ID: $ExtensionId" -ForegroundColor Green
Write-Host "Restart Google Chrome and confirm status at chrome://policy" -ForegroundColor Cyan
