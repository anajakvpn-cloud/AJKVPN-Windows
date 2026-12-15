# Downloads tun2socks.exe and wintun.dll into third_party\ (needed for TUN mode). Run once; needs internet.
param(
    [string]$Tun2SocksVersion = "v2.5.2",
    [string]$WintunVersion = "0.14.1"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$root = Split-Path -Parent $PSScriptRoot
$dst = Join-Path $root "third_party"
New-Item -ItemType Directory -Force -Path $dst | Out-Null
$tmp = Join-Path $env:TEMP "ajkvpn-deps"
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

if (-not (Test-Path "$dst\tun2socks.exe")) {
    $zip = "$tmp\t2s.zip"
    Invoke-WebRequest "https://github.com/xjasonlyu/tun2socks/releases/download/$Tun2SocksVersion/tun2socks-windows-amd64.zip" -OutFile $zip
    Expand-Archive $zip -DestinationPath "$tmp\t2s" -Force
    $exe = Get-ChildItem "$tmp\t2s" -Recurse -Filter "tun2socks*.exe" | Select-Object -First 1
    if (-not $exe) { throw "tun2socks.exe not found in the archive" }
    Copy-Item $exe.FullName "$dst\tun2socks.exe" -Force
}
if (-not (Test-Path "$dst\wintun.dll")) {
    $zip = "$tmp\wintun.zip"
    Invoke-WebRequest "https://www.wintun.net/builds/wintun-$WintunVersion.zip" -OutFile $zip
    Expand-Archive $zip -DestinationPath "$tmp\wintun" -Force
    $dll = Get-ChildItem "$tmp\wintun" -Recurse -Filter "wintun.dll" | Where-Object { $_.FullName -match "amd64" } | Select-Object -First 1
    if (-not $dll) { throw "wintun.dll (amd64) not found in the archive" }
    Copy-Item $dll.FullName "$dst\wintun.dll" -Force
}
Write-Host "OK: $dst\tun2socks.exe and $dst\wintun.dll"
