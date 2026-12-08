# Builds target\release\VPNKillSwitch.msi from target\release\VPNKillSwitch.exe.
# Needs WiX Toolset v3 (the WIX environment variable points at it). Run from the repo root
# after `cargo build --release`.
$ErrorActionPreference = 'Stop'
$version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$bin = Join-Path $env:WIX 'bin'
$out = 'target\release'
$obj = 'target\wix'
New-Item -ItemType Directory -Force $obj | Out-Null

# WixUI_Minimal shows a license page; give it the real license as RTF.
$text = (Get-Content LICENSE -Raw).Replace('\', '\\').Replace('{', '\{').Replace('}', '\}')
$rtf = '{\rtf1\ansi\deff0{\fonttbl{\f0 Consolas;}}\f0\fs16 ' + ($text -replace "`r?`n", "\par`n") + '}'
Set-Content -Path "$obj\License.rtf" -Value $rtf -Encoding ascii

& "$bin\candle.exe" -nologo -arch x64 -ext WixUIExtension -ext WixUtilExtension `
    "-dVersion=$version" "-dExe=$out\VPNKillSwitch.exe" '-dIcon=ui\icon.ico' "-dLicense=$obj\License.rtf" `
    -out "$obj\VPNKillSwitch.wixobj" installer\VPNKillSwitch.wxs
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& "$bin\light.exe" -nologo -ext WixUIExtension -ext WixUtilExtension -spdb `
    -out "$out\VPNKillSwitch.msi" "$obj\VPNKillSwitch.wixobj"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Write-Host "Built $out\VPNKillSwitch.msi (version $version)"
