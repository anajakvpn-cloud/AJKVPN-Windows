@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title AJKVPN - build Windows 8 + Windows 10/11 versions

rem ---- edit these lines if your folders differ ----
rem Windows 8 / 8.1 (and 7) version: the SAME Qt 6.8.3 as below. Official Qt 6 needs Windows 10 (error "entry point
rem SystemParametersInfoForDpi could not be located in Qt6Gui.dll"), so after the build its DLLs are replaced by the
rem Windows 7/8 build of Qt 6.8.3 (github.com/crystalidea/qt6windows7, downloaded automatically, needs internet once).
set QT_WIN8=C:\Qt\6.8.3\msvc2022_64
set QT_WIN10=C:\Qt\6.8.3\msvc2022_64
set OPENSSL=C:\Program Files\OpenSSL-Win64
rem ---------------------------------------------------

rem find the project folder: next to this file, or in an AJKVPN-Windows folder beside it
if not exist "scripts\build-windows.ps1" if exist "AJKVPN-Windows\scripts\build-windows.ps1" cd /d "%~dp0AJKVPN-Windows"
if not exist "scripts\build-windows.ps1" (
    echo.
    echo [ERROR] scripts\build-windows.ps1 not found.
    echo Put BUILD-BOTH.cmd inside the AJKVPN-Windows folder ^(next to CMakeLists.txt^) and run it again.
    echo Current folder: %CD%
    pause
    exit /b 1
)
if not exist "scripts\patch-qt-win7.ps1" (
    echo.
    echo [ERROR] scripts\patch-qt-win7.ps1 not found: copy the whole updated AJKVPN-Windows folder, not only this file.
    pause
    exit /b 1
)

set OK8=skipped
set OK10=skipped
if exist "dist\AJKVPN-portable-win8.zip"  del /q "dist\AJKVPN-portable-win8.zip"
if exist "dist\AJKVPN-portable-win10.zip" del /q "dist\AJKVPN-portable-win10.zip"
del /q "dist\AJKVPN-Setup-*.exe" 2>nul

if not exist "%QT_WIN10%\bin\windeployqt.exe" (
    echo.
    echo Qt 6.8.3 not found. Trying to download it automatically ^(needs Python + internet^)...
    set PY=
    where py >nul 2>nul && set PY=py
    if not defined PY where python >nul 2>nul && set PY=python
    if defined PY (
        !PY! -m pip install --upgrade aqtinstall
        !PY! -m aqt install-qt windows desktop 6.8.3 win64_msvc2022_64 -O C:\Qt
    ) else (
        echo Python not found, cannot auto-install.
    )
)

if exist "%QT_WIN8%\bin\windeployqt.exe" (
    echo.
    echo ===== Building Windows 7 / 8 / 8.1 version  ^(Qt 6.8.3 + Windows 7/8 Qt runtime^) =====
    powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\scripts\build-windows.ps1" -QtDir "%QT_WIN8%" -OpenSSLDir "%OPENSSL%" -Tag win8 -Win7
    if exist "dist\AJKVPN-portable-win8.zip" ( set OK8=OK ) else ( set OK8=FAILED - read the first red error above )
) else (
    echo.
    echo [skip] Qt not found at %QT_WIN8%
    echo        Install: Qt Maintenance Tool - Add or remove components - Qt 6.8.3 - MSVC 2022 64-bit.
    echo        Or install Python from python.org ^(tick "Add to PATH"^) and run this file again: it downloads Qt itself.
)

if exist "%QT_WIN10%\bin\windeployqt.exe" (
    echo.
    echo ===== Building Windows 10 / 11 version  ^(Qt 6.8.3^) =====
    powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\scripts\build-windows.ps1" -QtDir "%QT_WIN10%" -OpenSSLDir "%OPENSSL%" -Tag win10
    if exist "dist\AJKVPN-portable-win10.zip" ( set OK10=OK ) else ( set OK10=FAILED - read the first red error above )
) else (
    echo.
    echo [skip] Qt 6.8.3 not found at %QT_WIN10%
)

echo.
echo ==================== RESULT ====================
echo Windows 7 / 8 / 8.1 : %OK8%   ^(dist\AJKVPN-portable-win8.zip^)
echo Windows 10 / 11     : %OK10%   ^(dist\AJKVPN-portable-win10.zip^)
echo.
echo Setup installers ^(desktop shortcut option, Start menu, VC++ runtime included^):
for %%f in (dist\AJKVPN-Setup-*.exe) do echo    %%f
echo Portable zip on Windows 7 / 8 / 8.1: run vc_redist.x64.exe from the zip once before AJKVPN.exe.
echo ================================================
if exist dist explorer dist
pause
