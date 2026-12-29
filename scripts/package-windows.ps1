# Builds the distributable from a verified legacy bundle and a freshly built EXE.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BaseZip,
    [Parameter(Mandatory)][string]$BridgeExe,
    [Parameter(Mandatory)][string]$OutputZip
)

$ErrorActionPreference = 'Stop'
$BaseZip = (Resolve-Path -LiteralPath $BaseZip).Path
$BridgeExe = (Resolve-Path -LiteralPath $BridgeExe).Path
$OutputZip = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputZip)
$repo = Split-Path $PSScriptRoot -Parent
$baseHash = '423bf3982512d823899d41c8eb61b5f9825f685d5a6f5bf67530c2941716c419'
if ((Get-FileHash -LiteralPath $BaseZip -Algorithm SHA256).Hash -ne $baseHash) {
    throw 'BaseZip must be the original zapret-lan-bridge-v1.24.zip from GitHub Releases.'
}

$manifest = Get-Content -LiteralPath (Join-Path $repo 'bridge-rs/Cargo.toml') -Raw
if ($manifest -notmatch '(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"') { throw 'Cannot read release version' }
$version = $Matches[1]
$versionText = & $BridgeExe --version
if ($LASTEXITCODE -ne 0 -or ($versionText -join "`n") -notmatch " v$([regex]::Escape($version))\s*$") {
    throw "Expected a runnable Bridge executable for version $version"
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('bridge-package-' + [guid]::NewGuid())
try {
    $expanded = Join-Path $temp 'base'
    Expand-Archive -LiteralPath $BaseZip -DestinationPath $expanded
    $roots = @(Get-ChildItem -LiteralPath $expanded -Filter 'service.bat' -Recurse -File |
        Where-Object {
            (Test-Path -LiteralPath (Join-Path $_.DirectoryName 'bin/winws.exe') -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $_.DirectoryName 'winws.exe') -PathType Leaf)
        })
    if ($roots.Count -ne 1) { throw 'Expected exactly one usable distribution in the base ZIP' }
    $base = $roots[0].DirectoryName
    $stage = Join-Path $temp 'package'
    New-Item -ItemType Directory -Path $stage | Out-Null

    # Keep bundled tools, data and notices; replace all tracked runtime files with this checkout.
    Copy-Item -Path (Join-Path $base '*') -Destination $stage -Recurse -Force
    $runtimeFiles = @('LICENSE', 'README.md', 'service.bat', 'fix_browsers.reg',
        'restore_network_defaults.bat', 'stop_old_services.bat', 'update_hosts.bat',
        'nullsproxy.mobileconfig', 'supercell.mobileconfig', 'yandexdns.mobileconfig')
    foreach ($name in $runtimeFiles) {
        Copy-Item -LiteralPath (Join-Path $repo $name) -Destination $stage -Force
    }
    # readme.txt was replaced by README.md plus docs/; keep old bundles from shipping it.
    Remove-Item -LiteralPath (Join-Path $stage 'readme.txt') -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath (Join-Path $repo 'docs') -Destination $stage -Recurse -Force
    foreach ($name in @('lists', 'presets')) {
        $dest = Join-Path $stage $name
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Copy-Item -Path (Join-Path $repo "$name/*") -Destination $dest -Recurse -Force
    }

    $bin = Join-Path $stage 'bin'
    if (!(Test-Path -LiteralPath $bin)) { New-Item -ItemType Directory -Path $bin | Out-Null }
    # The unified process no longer ships external proxy helpers: Telegram runs in-process.
    Get-ChildItem -LiteralPath $stage -Recurse -File -Force | Where-Object {
        $_.Name -in @('ZapretTVBridge.exe', 'ZapretTVBridge_old.exe', 'tg_secret.txt', 'TELEGRAM_CONNECT_INFO.txt', 'routing_rules.bin', 'bridge_settings.json', 'zapret_settings.json', 'winws.log', 'tgwsproxy.exe', 'tun2socks.exe') -or
        $_.Extension -in @('.pid', '.ip', '.log', '.dat') -or $_.Name -like '*.log.old'
    } | Remove-Item -Force
    if (Get-ChildItem -LiteralPath $stage -Recurse -File -Filter 'tgwsproxy.exe') {
        throw 'External tgwsproxy.exe must not be present in the unified distribution'
    }
    Copy-Item -LiteralPath $BridgeExe -Destination (Join-Path $bin 'ZapretTVBridge.exe')

    Copy-Item -LiteralPath (Join-Path $repo 'bridge-rs/src/dashboard/OFL-NunitoSans.txt') -Destination $stage -Force

    $tools = if (Test-Path -LiteralPath (Join-Path $bin 'winws.exe')) { $bin } else { $stage }
    $required = @('winws.exe', 'WinDivert.dll', 'WinDivert64.sys')
    $required += Get-ChildItem -LiteralPath (Join-Path $stage 'presets') -Filter '*.bat' -File |
        Select-String -Pattern '%BIN%([A-Za-z0-9_.-]+)' -AllMatches |
        ForEach-Object { $_.Matches | ForEach-Object { $_.Groups[1].Value } } | Sort-Object -Unique
    foreach ($name in $required) {
        if (!(Test-Path -LiteralPath (Join-Path $tools $name) -PathType Leaf)) {
            throw "Missing bundled Zapret file: $name"
        }
    }

    New-Item -ItemType Directory -Path (Split-Path $OutputZip -Parent) -Force | Out-Null
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $OutputZip -Force
    $hash = (Get-FileHash -LiteralPath $OutputZip -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath "$OutputZip.sha256" -Encoding ascii -Value "$hash  $(Split-Path $OutputZip -Leaf)"
} finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
