# Builds AJKVPN for Windows and produces dist\AJKVPN-Setup-<version><-tag>.exe + dist\AJKVPN-portable<-tag>.zip
# Needs: Visual Studio (C++), CMake, Qt 6 (MSVC 64-bit), OpenSSL 3 (64-bit), Inno Setup 6 (installer only).
# Example:  .\scripts\build-windows.ps1 -QtDir C:\Qt\6.5.3\msvc2019_64 -OpenSSLDir "C:\Program Files\OpenSSL-Win64"
param(
    [string]$QtDir = "C:\Qt\6.8.3\msvc2022_64",
    [string]$OpenSSLDir = "C:\Program Files\OpenSSL-Win64",
    [string]$Iscc = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    [string]$Tag = "",     # e.g. win8 / win10: output dist\AJKVPN-portable-<Tag>.zip + AJKVPN-Setup-<ver>-<Tag>.exe, own build folder
    [switch]$Win7          # replace the Qt DLLs with the Windows 7 / 8 / 8.1 build of the same Qt version (scripts\patch-qt-win7.ps1)
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Works from any terminal (plain PowerShell, VS Code): load the Visual Studio C++ environment if cl.exe is not on PATH
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { throw "Visual Studio not found (vswhere.exe missing). Install Visual Studio with 'Desktop development with C++'." }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $bat = if ($vs) { Join-Path $vs "VC\Auxiliary\Build\vcvars64.bat" } else { "" }
    if (-not $bat -or -not (Test-Path $bat)) { throw "C++ build tools not found. In Visual Studio Installer add 'Desktop development with C++'." }
    cmd /c "`"$bat`" >nul && set" | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] } }
    Write-Host "Loaded MSVC environment from $vs"
}
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE). Read the first error above." } }

if (-not (Test-Path "$QtDir\bin\windeployqt.exe")) { throw "Qt not found: $QtDir\bin\windeployqt.exe" }
if (-not (Test-Path "$OpenSSLDir\include\openssl")) { throw "OpenSSL not found: $OpenSSLDir (need the full installer with include\openssl)" }

& "$PSScriptRoot\fetch-tun-deps.ps1"      # tun2socks.exe + wintun.dll for TUN mode

$bd = if ($Tag) { "build-$Tag" } else { "build" }
Remove-Item $bd -Recurse -Force -ErrorAction SilentlyContinue
# Prefer Ninja (found on PATH or inside Visual Studio); otherwise CMake's default Visual Studio generator
$gen = @()
if (-not (Get-Command ninja -ErrorAction SilentlyContinue) -and $env:VSINSTALLDIR) {
    $vsNinja = Join-Path $env:VSINSTALLDIR "Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja"
    if (Test-Path "$vsNinja\ninja.exe") { $env:PATH = "$vsNinja;$env:PATH" }
}
if (Get-Command ninja -ErrorAction SilentlyContinue) { $gen = @("-G", "Ninja") } else { $gen = @("-A", "x64") }
Write-Host "CMake generator args: $gen"
cmake -S . -B $bd @gen -DCMAKE_PREFIX_PATH="$QtDir" -DOPENSSL_ROOT_DIR="$OpenSSLDir" -DCMAKE_BUILD_TYPE=Release
Check "CMake configure"
cmake --build $bd --config Release --parallel
Check "Build"

$exe = Get-ChildItem $bd -Recurse -Filter AJKVPN.exe | Select-Object -First 1
if (-not $exe) { throw "AJKVPN.exe was not produced" }

$sfx = if ($Tag) { "-$Tag" } else { "" }
$dist = Join-Path $root "dist\AJKVPN$sfx"
Stop-Process -Name AJKVPN, tun2socks -Force -ErrorAction SilentlyContinue   # a running copy locks the DLLs in dist\
Start-Sleep -Milliseconds 800
if (Test-Path $dist) { Remove-Item $dist -Recurse -Force }
New-Item -ItemType Directory -Path $dist | Out-Null
Copy-Item $exe.FullName $dist
Copy-Item "third_party\tun2socks.exe" $dist
Copy-Item "third_party\wintun.dll" $dist
& "$QtDir\bin\windeployqt.exe" --release --no-translations --no-system-d3d-compiler --no-opengl-sw "$dist\AJKVPN.exe"
Check "windeployqt"
if ($Win7) {
    # Official Qt 6 calls Windows 10-only functions (SystemParametersInfoForDpi ...): swap in the Windows 7/8 build of this Qt version
    $qtVer = ""
    try { $qtVer = (& "$QtDir\bin\qtpaths.exe" --qt-query QT_VERSION 2>$null | Select-Object -First 1).Trim() } catch { }
    if (-not ($qtVer -match '^\d+\.\d+\.\d+$')) { if ($QtDir -match '\\(\d+\.\d+\.\d+)\\') { $qtVer = $Matches[1] } }
    if (-not $qtVer) { throw "Cannot tell the Qt version of $QtDir" }
    & "$PSScriptRoot\patch-qt-win7.ps1" -Dist $dist -QtVersion $qtVer
}
# OpenSSL 3.x ships libssl-3-x64.dll, 4.x ships libssl-4-x64.dll: copy whichever version was linked (bin\ first, never tests\)
foreach ($pat in "libssl-*-x64.dll", "libcrypto-*-x64.dll") {
    $src = Get-ChildItem -Path $OpenSSLDir -Recurse -Filter $pat | Where-Object { $_.FullName -notmatch "\\tests\\" } | Sort-Object { $_.FullName -notmatch "\\bin\\" } | Select-Object -First 1
    if (-not $src) { throw "$pat not found under $OpenSSLDir" }
    Copy-Item $src.FullName $dist
}
Compress-Archive -Path "$dist\*" -DestinationPath (Join-Path $root "dist\AJKVPN-portable$sfx.zip") -Force
Write-Host "Portable zip: dist\AJKVPN-portable$sfx.zip"
# ---- installer: dist\AJKVPN-Setup-<version><-tag>.exe (desktop shortcut option, Start menu, ajk:// links, VC++ runtime)
$ver = "1.0.0"
if ((Get-Content "CMakeLists.txt" -Raw) -match 'project\(AJKVPN VERSION (\d+\.\d+\.\d+)') { $ver = $Matches[1] }
function Find-Iscc {
    foreach ($p in @($Iscc, "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
                     "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe")) { if ($p -and (Test-Path $p)) { return $p } }
    $c = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    return $null
}
$isccExe = Find-Iscc
if (-not $isccExe) {
    Write-Host "Inno Setup 6 not found: installing it (needs internet once)..."
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        winget install -e --id JRSoftware.InnoSetup --silent --accept-package-agreements --accept-source-agreements | Out-Host
    }
    $isccExe = Find-Iscc
    if (-not $isccExe) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $is = Join-Path $env:TEMP "innosetup.exe"
            Invoke-WebRequest "https://jrsoftware.org/download.php/is.exe" -OutFile $is -UseBasicParsing
            Start-Process $is -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CURRENTUSER" -Wait
        } catch { Write-Host "Inno Setup download failed: $($_.Exception.Message)" }
        $isccExe = Find-Iscc
    }
}
if ($isccExe) {
    & $isccExe "/DMyAppVersion=$ver" "/DSfx=$sfx" "installer\ajkvpn.iss"
    Check "Inno Setup"
    Write-Host "Installer: dist\AJKVPN-Setup-$ver$sfx.exe"
} else {
    Write-Host "Inno Setup not available: installer skipped (portable zip is ready). Install it from https://jrsoftware.org/isdl.php"
}
