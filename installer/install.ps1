# VPN Kill Switch installer for Windows: no admin rights needed.
#
#   Install or update:  irm https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.ps1 | iex
#   Uninstall:          & ([scriptblock]::Create((irm https://github.com/YofaGh/vpn-killswitch/releases/latest/download/install.ps1))) -Uninstall
#
# Puts VPNKillSwitch.exe in %LOCALAPPDATA%\Programs\VPNKillSwitch (checked against its
# SHA-256 from the release) and adds a Start menu shortcut. Settings are never touched.
param(
    [switch]$Uninstall,
    # A release tag like v0.2.0; the newest release when left out.
    [string]$Version = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # the progress bar makes downloads much slower
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$repo = 'YofaGh/vpn-killswitch'
$dir = Join-Path $env:LOCALAPPDATA 'Programs\VPNKillSwitch'
$exe = Join-Path $dir 'VPNKillSwitch.exe'
$shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'VPN Kill Switch.lnk'

# Replacing or removing the exe fails while it runs, so ask first instead of killing it.
$running = Get-Process VPNKillSwitch -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe }
if ($running) {
    throw 'VPN Kill Switch is running. Quit it from its tray icon, then run this again.'
}

if ($Uninstall) {
    Remove-Item $shortcut -ErrorAction SilentlyContinue
    Remove-Item $dir -Recurse -ErrorAction SilentlyContinue
    Write-Host 'VPN Kill Switch removed. Your settings are still in' (Join-Path $env:APPDATA 'vpn-killswitch')
    return
}

$base = if ($env:VKS_BASE_URL) { $env:VKS_BASE_URL } # for testing against a local copy
        elseif ($Version) { "https://github.com/$repo/releases/download/$Version" }
        else { "https://github.com/$repo/releases/latest/download" }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('vpn-killswitch-' + [guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
    Write-Host 'Downloading VPN Kill Switch...'
    Invoke-WebRequest "$base/VPNKillSwitch.exe" -OutFile "$tmp\VPNKillSwitch.exe" -UseBasicParsing
    Invoke-WebRequest "$base/VPNKillSwitch.exe.sha256" -OutFile "$tmp\sum" -UseBasicParsing
    $want = ((Get-Content "$tmp\sum" -Raw).Trim() -split '\s+')[0].ToLower()
    $got = (Get-FileHash "$tmp\VPNKillSwitch.exe" -Algorithm SHA256).Hash.ToLower()
    if ($want -ne $got) {
        throw "Checksum mismatch: expected $want, got $got. Nothing was installed."
    }

    New-Item -ItemType Directory -Force $dir | Out-Null
    Move-Item "$tmp\VPNKillSwitch.exe" $exe -Force
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($shortcut)
    $link.TargetPath = $exe
    $link.WorkingDirectory = $dir
    $link.Save()
} finally {
    Remove-Item $tmp -Recurse -ErrorAction SilentlyContinue
}

Write-Host "Installed to $exe"
Write-Host 'Start it from the Start menu: VPN Kill Switch.'
