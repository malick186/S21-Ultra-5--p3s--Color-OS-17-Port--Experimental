param(
    [Parameter(Mandatory)][ValidateSet('BeforeRC5','AfterFailedRC5','BeforeRC6','AfterFailedRC6','BeforeRC7','AfterFailedRC7')][string]$Phase,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$adb = Join-Path $project 'tools/platform-tools/adb.exe'
$state = (& $adb -d get-state)
if ($LASTEXITCODE -or $state -ne 'recovery') { throw 'Owner recovery must be available to read boot logs.' }
$identity = @(& $adb -d shell -T -n 'getprop ro.boot.em.model; getprop ro.product.device; getprop ro.boot.bootloader; getprop ro.orangefox.boot; sha256sum /dev/block/by-name/recovery')
if ($LASTEXITCODE -or $identity.Count -ne 5 -or ($identity[0..3] -join '/') -ne 'SM-G998B/p3s/G998BXXSJHZC2/1' -or
    $identity[4] -notmatch '^004ebbb37f200e9d6072281e50ca465aa8b55f5050c8014f3fc382b45949d5dd\s') {
    throw 'Unexpected recovery or handset.'
}

$isRC7 = $Phase -in 'BeforeRC7','AfterFailedRC7'
New-Item -ItemType Directory -Path $OutputDirectory -Force:(!$isRC7) | Out-Null
$mounts = @(& $adb -d shell -T -n 'cat /proc/mounts')
if ($LASTEXITCODE) { throw 'Could not read recovery mounts.' }
$mounts | Set-Content -LiteralPath (Join-Path $OutputDirectory 'recovery-mounts.txt') -Encoding utf8
$listing = @(& $adb -d shell -T -n 'ls -1 /sys/fs/pstore 2>&1')
$pstoreRead = $LASTEXITCODE -eq 0
$listing | Set-Content -LiteralPath (Join-Path $OutputDirectory 'pstore-list.txt') -Encoding utf8

$paths = [ordered]@{}
if ($pstoreRead) {
    foreach ($name in $listing) {
        if ($name -match '^[a-z0-9][a-z0-9_.-]*-ramoops[a-z0-9_.-]*$') { $paths[$name] = "/sys/fs/pstore/$name" }
    }
}
$paths['recovery.log'] = '/tmp/recovery.log'
$paths['cache-last_log'] = '/cache/recovery/last_log'
$paths['cache-last_kmsg'] = '/cache/recovery/last_kmsg'
$paths['cache-recovery_sudden_reset_last_kmsg.log'] = '/cache/recovery/recovery_sudden_reset_last_kmsg.log'
$paths['proc-last_kmsg'] = '/proc/last_kmsg'
if ($isRC7) {
    $paths['proc-reset_reason'] = '/proc/reset_reason'
    $paths['proc-boot_stat'] = '/proc/boot_stat'
}
$records = [ordered]@{}
$unavailable = @()
foreach ($name in $paths.Keys) {
    $remote = $paths[$name]
    & $adb -d shell -T -n "test -r '$remote'" 2>$null
    if ($LASTEXITCODE) { $unavailable += $remote; continue }

    $local = Join-Path $OutputDirectory $name
    & $adb -d pull $remote $local
    if ($LASTEXITCODE) { $unavailable += $remote; continue }
    $records[$name] = [ordered]@{
        source = $remote
        bytes = (Get-Item -LiteralPath $local).Length
        sha256 = (Get-FileHash -LiteralPath $local).Hash.ToLowerInvariant()
    }
}
[ordered]@{
    phase = $Phase
    utc = [DateTime]::UtcNow.ToString('o')
    pstore_list_readable = $pstoreRead
    pstore_records_found = @($paths.Keys | Where-Object { $_ -match '-ramoops' }).Count
    captured = $records
    unavailable = $unavailable
} | ConvertTo-Json -Depth 5 | Tee-Object -FilePath (Join-Path $OutputDirectory 'boot-log-capture.json')
