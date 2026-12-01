@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul 2>&1

set "BRIDGE_EXE=%~dp0bin\ZapretTVBridge.exe"
if not exist "%BRIDGE_EXE%" set "BRIDGE_EXE=%~dp0ZapretTVBridge.exe"
if not exist "%BRIDGE_EXE%" (
    echo [!] Не найден ZapretTVBridge.exe. Распакуйте полный архив из Releases.
    if "%~1"=="" pause
    exit /b 1
)

if "%~1"=="" goto :menu
set "BRIDGE_ARG="
if /i "%~1"=="install" set "BRIDGE_ARG=--install-all"
if /i "%~1"=="remove" set "BRIDGE_ARG=--remove-all"
if /i "%~1"=="status" set "BRIDGE_ARG=--status"
if /i "%~1"=="start" set "BRIDGE_ARG=--start"
if /i "%~1"=="stop" set "BRIDGE_ARG=--stop"
if /i "%~1"=="restart" set "BRIDGE_ARG=--restart"
if /i "%~1"=="optimize-browsers" set "BRIDGE_ARG=--optimize-browsers"
if /i "%~1"=="fix-browsers" set "BRIDGE_ARG=--optimize-browsers"
if /i "%~1"=="sync-rules" set "BRIDGE_ARG=--sync-rules"
if /i "%~1"=="parse-rules" set "BRIDGE_ARG=--sync-rules"
if /i "%~1"=="check-update" set "BRIDGE_ARG=--check-update"
if /i "%~1"=="update" set "BRIDGE_ARG=--update"
if /i "%~1"=="self-update" set "BRIDGE_ARG=--update"
if not defined BRIDGE_ARG (
    echo [!] Неизвестная команда. Запустите service.bat без параметров, чтобы открыть меню.
    exit /b 2
)
if /i "%~1"=="install" if not "%~2"=="" goto :install_strategy
"%BRIDGE_EXE%" %BRIDGE_ARG%
exit /b %errorlevel%

:install_strategy
"%BRIDGE_EXE%" --install-all "%~2"
exit /b %errorlevel%

:menu
"%BRIDGE_EXE%" --menu
exit /b %errorlevel%
