# Hole installer for Windows (PowerShell)
# Usage: irm hole.onl/get.ps1 | iex

$ErrorActionPreference = 'Stop'

$Repo    = "Annatar3/Hole"
$Asset   = "hole-win-x64.exe"
$InstDir = if ($env:INSTALL_DIR) { $env:INSTALL_DIR } else { "$env:LOCALAPPDATA\hole" }
$BinPath = Join-Path $InstDir "hole.exe"

Write-Host ""
Write-Host "Hole installer"
Write-Host "--------------"
Write-Host "  Platform : Windows x64"
Write-Host "  Install  : $BinPath"
Write-Host ""

# Resolve latest release
$ApiUrl  = "https://api.github.com/repos/$Repo/releases/latest"
$Release = Invoke-RestMethod -Uri $ApiUrl -Headers @{ 'User-Agent' = 'hole-installer' }
$DownloadUrl = ($Release.assets | Where-Object { $_.name -eq $Asset } | Select-Object -First 1).browser_download_url

if (-not $DownloadUrl) {
    Write-Error "Could not find asset '$Asset' in latest release. Check https://github.com/$Repo/releases"
    exit 1
}

Write-Host "  Version  : $($Release.tag_name)"
Write-Host ""

# Download
if (-not (Test-Path $InstDir)) { New-Item -ItemType Directory -Path $InstDir | Out-Null }
$TmpPath = "$BinPath.download"
Invoke-WebRequest -Uri $DownloadUrl -OutFile $TmpPath

# Releases publish SHA256SUMS next to the binaries. A binary that does not
# match its published checksum is never installed.
$SumsUrl = ($Release.assets | Where-Object { $_.name -eq 'SHA256SUMS' } | Select-Object -First 1).browser_download_url
if (-not $SumsUrl) {
    Remove-Item $TmpPath -Force
    Write-Error "This release has no SHA256SUMS file, so the download cannot be verified. Install hole 0.6.0 or newer."
    exit 1
}
$Sums = (Invoke-WebRequest -Uri $SumsUrl -UseBasicParsing).Content
if ($Sums -is [byte[]]) { $Sums = [Text.Encoding]::UTF8.GetString($Sums) }
$Want = ($Sums -split "`n" | Where-Object { $_ -match "\s\*?$([regex]::Escape($Asset))\s*$" } | Select-Object -First 1) -replace '\s.*$', ''
$Got  = (Get-FileHash -Path $TmpPath -Algorithm SHA256).Hash.ToLower()
if (-not $Want -or $Want.ToLower() -ne $Got) {
    Remove-Item $TmpPath -Force
    Write-Error "Checksum mismatch for $Asset (expected '$Want', got '$Got'). Nothing was installed."
    exit 1
}
Write-Host "  Checksum : ok"
Move-Item -Path $TmpPath -Destination $BinPath -Force

Write-Host "OK  Installed to $BinPath"
Write-Host ""

# Check PATH
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstDir", "User")
    Write-Host "Added $InstDir to your user PATH."
    Write-Host "Restart your terminal, then run:  hole help"
} else {
    Write-Host "Run:  hole help"
}

Write-Host ""
