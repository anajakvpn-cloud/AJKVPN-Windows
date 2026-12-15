# Makes a deployed AJKVPN folder start on Windows 7 / 8 / 8.1.
#
# Official Qt 6 DLLs call Windows 10-only functions (SystemParametersInfoForDpi, GetDpiForWindow, d3d12.dll ...), so on Windows 8
# AJKVPN.exe stops with "The procedure entry point SystemParametersInfoForDpi could not be located in ... Qt6Gui.dll".
# crystalidea/qt6windows7 publishes the same Qt version rebuilt with fallbacks for Windows 7 / 8 / 8.1 (same ABI). This script
# downloads that build for the Qt version the app was compiled with and replaces, by file name, every Qt DLL / plugin that
# windeployqt put into the folder (Qt6Core, Qt6Gui, Qt6Widgets, Qt6Network, platforms\qwindows.dll, styles ...).
#
#   .\scripts\patch-qt-win7.ps1 -Dist dist\AJKVPN-win8 -QtVersion 6.8.3
param(
    [Parameter(Mandatory = $true)][string]$Dist,
    [Parameter(Mandatory = $true)][string]$QtVersion
)
$ErrorActionPreference = "Stop"
$supported = @("6.6.0", "6.6.1", "6.6.2", "6.6.3", "6.7.2", "6.7.3", "6.8.0", "6.8.1", "6.8.2", "6.8.3", "6.8.4", "6.8.5")
if ($supported -notcontains $QtVersion) {
    throw "No Windows 7/8 build of Qt $QtVersion (x64) exists. Build the Windows 8 version with one of: $($supported -join ', ') (6.8.3 recommended)."
}
if (-not (Test-Path "$Dist\Qt6Gui.dll")) { throw "Qt6Gui.dll not found in $Dist (run windeployqt first)" }

$tag = "v$QtVersion"
$url = "https://github.com/crystalidea/qt6windows7/releases/download/$tag/qt6_x64_to_run_on_windows7.7z"
$cache = Join-Path $env:TEMP "ajkvpn-qt6win7-$QtVersion"
$archive = Join-Path $cache "qt6_x64_to_run_on_windows7.7z"
$out = Join-Path $cache "x"
New-Item -ItemType Directory -Force -Path $cache | Out-Null

if (-not (Test-Path $archive)) {
    Write-Host "Downloading the Windows 7/8 Qt $QtVersion runtime: $url"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest -Uri $url -OutFile "$archive.part" -UseBasicParsing
    Move-Item "$archive.part" $archive -Force
}

if (-not (Test-Path $out)) {
    New-Item -ItemType Directory -Force -Path $out | Out-Null
    $sevenZip = @("$env:ProgramFiles\7-Zip\7z.exe", "${env:ProgramFiles(x86)}\7-Zip\7z.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($sevenZip) {
        & $sevenZip x $archive "-o$out" -y | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "7-Zip could not extract $archive" }
    } else {
        tar -xf $archive -C $out                                  # Windows 10/11 tar.exe (libarchive) reads .7z
        if ($LASTEXITCODE -ne 0) {
            Remove-Item $out -Recurse -Force
            throw "Cannot extract $archive. Install 7-Zip (https://www.7-zip.org) and run the build again."
        }
    }
}

# index the patched files by name (first one wins: bin\ before plugin copies elsewhere)
$patched = @{}
Get-ChildItem $out -Recurse -File -Include *.dll | Sort-Object { $_.FullName.Length } | ForEach-Object {
    $k = $_.Name.ToLowerInvariant()
    if (-not $patched.ContainsKey($k)) { $patched[$k] = $_.FullName }
}

$replaced = @(); $kept = @()
Get-ChildItem $Dist -Recurse -File -Include *.dll | ForEach-Object {
    $k = $_.Name.ToLowerInvariant()
    if ($k -like "libssl*" -or $k -like "libcrypto*" -or $k -eq "wintun.dll") { return }          # not Qt
    if ($patched.ContainsKey($k)) { Copy-Item $patched[$k] $_.FullName -Force; $replaced += $_.Name }
    elseif ($k -like "qt6*" -or $_.DirectoryName -ne (Resolve-Path $Dist).Path) { $kept += $_.Name }
}

foreach ($must in "Qt6Core.dll", "Qt6Gui.dll", "Qt6Widgets.dll", "qwindows.dll") {
    if ($replaced -notcontains $must) { throw "The Windows 7/8 Qt package has no ${must}: the Windows 8 build would still fail. Package: $url" }
}
Write-Host "Windows 7/8 Qt runtime: replaced $($replaced.Count) files: $($replaced -join ', ')"
if ($kept.Count) { Write-Host "Kept from the official Qt (not in the Windows 7/8 package): $($kept -join ', ')" }

