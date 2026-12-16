# Builds hev-socks5-tunnel.exe (heiher/hev-socks5-tunnel, MIT: C + lwIP, the TUN packet engine) into third_party\.
# Same recipe as hev's own CI: clang targeting MSVC + GNU make + Git's sh. Needs Visual Studio (C++), LLVM/clang, git.
param(
    [string]$Ref = "main",
    [string]$Arch = "x64"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dst = Join-Path $root "third_party"
New-Item -ItemType Directory -Force -Path $dst | Out-Null
if (Test-Path "$dst\hev-socks5-tunnel.exe") { Write-Host "OK: $dst\hev-socks5-tunnel.exe already there"; exit 0 }

$src = Join-Path $root "build-hev\hev-socks5-tunnel"
if (-not (Test-Path "$src\Makefile")) {
    Remove-Item (Split-Path $src) -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path (Split-Path $src) | Out-Null
    git clone --depth 1 --branch $Ref --recurse-submodules --shallow-submodules https://github.com/heiher/hev-socks5-tunnel.git $src
    if ($LASTEXITCODE -ne 0) { throw "git clone hev-socks5-tunnel failed" }
}

# Visual Studio developer environment (INCLUDE / LIB / ...) for clang's MSVC target
if (-not $env:VCToolsInstallDir) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw "Visual Studio with C++ tools not found" }
    $vcvars = Join-Path $vs "VC\Auxiliary\Build\vcvarsall.bat"
    $hostArch = if ($Arch -eq "x64") { "x64" } elseif ($Arch -eq "x86") { "x64_x86" } else { "x64_arm64" }
    cmd /c "`"$vcvars`" $hostArch >nul && set" | ForEach-Object { if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path "env:$($Matches[1])" -Value $Matches[2] } }
}
# clang / llvm-ar: LLVM install, else the clang that ships with Visual Studio
foreach ($d in @("$env:ProgramFiles\LLVM\bin", "$env:VSINSTALLDIR\VC\Tools\Llvm\x64\bin")) { if (Test-Path "$d\clang.exe") { $env:PATH = "$d;$env:PATH"; break } }
if (-not (Get-Command clang -ErrorAction SilentlyContinue)) { throw "clang not found (install LLVM or the VS 'C++ Clang tools' component)" }
if (-not (Get-Command make -ErrorAction SilentlyContinue)) {
    choco install make --no-progress -y | Out-Host
    $env:PATH = "$env:ProgramData\chocolatey\bin;$env:PATH"
}
$env:PATH = "$env:PATH;$env:ProgramFiles\Git\usr\bin"          # sh, mkdir, ... for the Makefile (after MSVC / LLVM)

Push-Location $src
try {
    make ARCH=$Arch -j4
    if ($LASTEXITCODE -ne 0) { throw "make hev-socks5-tunnel failed (exit $LASTEXITCODE). Read the first error above." }
} finally { Pop-Location }
$exe = Join-Path $src "bin\hev-socks5-tunnel.exe"
if (-not (Test-Path $exe)) { throw "hev-socks5-tunnel.exe was not produced" }
Copy-Item $exe "$dst\hev-socks5-tunnel.exe" -Force
Write-Host "OK: $dst\hev-socks5-tunnel.exe ($((Get-Item $exe).Length) bytes)"
