@echo off
findstr /C:"rutracker.org" "%WINDIR%\System32\drivers\etc\hosts" >nul
if %errorlevel% neq 0 (
    echo. >> "%WINDIR%\System32\drivers\etc\hosts"
    echo # Direct DNS Poisoning Protection >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 104.21.32.39 rutracker.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 104.21.48.196 animevost.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 104.21.48.196 animevost.tv >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 104.21.48.196 animevost.top >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 104.21.48.196 animevost.me >> "%WINDIR%\System32\drivers\etc\hosts"
)

findstr /C:"cdn.battleye.com" "%WINDIR%\System32\drivers\etc\hosts" >nul
if %errorlevel% neq 0 (
    echo. >> "%WINDIR%\System32\drivers\etc\hosts"
    echo # BattlEye Anti-Cheat Global CDN >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 185.229.190.148 cdn.battleye.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 185.229.190.148 battleye.becdn.net >> "%WINDIR%\System32\drivers\etc\hosts"
)

findstr /C:"updates.discord.com" "%WINDIR%\System32\drivers\etc\hosts" >nul
if %errorlevel% neq 0 (
    echo. >> "%WINDIR%\System32\drivers\etc\hosts"
    echo # Discord Media & Updates CDN >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.138.232 discord.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.137.232 discord.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.128.233 discord.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.135.232 discord.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.138.232 updates.discord.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.137.232 updates.discord.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.138.232 media.discordapp.net >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.137.232 media.discordapp.net >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.138.232 images-ext-1.discordapp.net >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.138.232 images-ext-2.discordapp.net >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.138.232 cdn.discordapp.com >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 162.159.137.232 cdn.discordapp.com >> "%WINDIR%\System32\drivers\etc\hosts"
)

findstr /C:"desktop.telegram.org" "%WINDIR%\System32\drivers\etc\hosts" >nul
if %errorlevel% neq 0 (
    echo. >> "%WINDIR%\System32\drivers\etc\hosts"
    echo # Telegram Web & Desktop Endpoints >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 my.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 desktop.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 oauth.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 core.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 t.me >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 api.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 web.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 venus.web.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 vesta.web.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 kws2.web.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 kws4.web.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 zws2.web.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
    echo 149.154.167.220 zws4.web.telegram.org >> "%WINDIR%\System32\drivers\etc\hosts"
)

ipconfig /flushdns >nul
