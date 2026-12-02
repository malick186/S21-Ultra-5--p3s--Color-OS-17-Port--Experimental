<#
.SYNOPSIS
Arms a pstore marker and records evidence of its retention on the SM-G998B.
.DESCRIPTION
Arm writes one nonce to the enforcing producer's RAM pmsg ring. ObserveDownload
and Capture read the connected device. The operator controls all reboots and
any separate recovery installation. Use a new evidence directory for each run.
CheckRecovery validates the signed recovery, enforcement and pstore mount
without arming a marker or collecting records.
#>
[CmdletBinding(DefaultParameterSetName = 'Arm')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Arm')][switch] $Arm,
    [Parameter(Mandatory, ParameterSetName = 'ObserveDownload')][switch] $ObserveDownload,
    [Parameter(Mandatory, ParameterSetName = 'Capture')][switch] $Capture,
    [Parameter(Mandatory, ParameterSetName = 'CheckRecovery')][switch] $CheckRecovery,
    [Parameter(Mandatory, ParameterSetName = 'Arm')]
    [Parameter(Mandatory, ParameterSetName = 'ObserveDownload')]
    [Parameter(Mandatory, ParameterSetName = 'Capture')][string] $EvidenceDirectory,
    [Parameter(ParameterSetName = 'Arm')]
    [ValidateSet('StockC2','OwnerOrangeFox')][string] $Producer = 'StockC2',
    [Parameter(ParameterSetName = 'ObserveDownload')]
    [ValidateSet('AlreadyInstalled','FlashedInDownload')][string] $RecoverySetup
)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$adb = Join-Path $project 'tools/platform-tools/adb.exe'
$samloader = Join-Path $project 'tools/samloader-2.2.0/samloader.exe'
$ownerRecoveryHash = '9bb52df257d3964acdca7ae535442d6142a757151a0a1c4843507c06767804dd'
$ownerVbmetaHash = 'fc13fc14b15adfcf5f495eb2764f679784e41a57add49dfe1dde79798059d221'
$recoveryProfile = 'c2-orangefox-enforcing-startup'
$bootIdPattern = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
$recordPattern = '^(?:pmsg|console|dmesg|ftrace)-ramoops-[0-9]+(?:\.enc\.z)?$'
$ignoreEncoding = New-Object System.Text.UTF8Encoding($false)

function Invoke-Adb {
    $result = @(& $adb -d @args)
    if ($LASTEXITCODE -ne 0) { throw "ADB failed during $($args[0])." }
    $result
}

function Write-Evidence([string] $Path, $Data) {
    if (Test-Path -LiteralPath $Path) { throw 'Use an unused evidence path.' }
    [IO.File]::WriteAllText($Path, ($Data | ConvertTo-Json -Depth 6) + "`n", $ignoreEncoding)
}

function Read-BootId {
    $bootId = @(Invoke-Adb shell -T -n 'cat /proc/sys/kernel/random/boot_id')
    if ($bootId.Count -ne 1 -or $bootId[0] -cnotmatch $bootIdPattern) { throw 'Invalid kernel boot ID.' }
    $bootId[0]
}

function Read-TransportId {
    $serial = @(Invoke-Adb get-serialno)
    if ($serial.Count -ne 1 -or $serial[0] -cnotmatch '^[A-Za-z0-9._-]{3,128}$' -or $serial[0] -eq 'unknown') {
        throw 'Could not identify the connected USB device.'
    }
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        ([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($serial[0])))).Replace('-', '').ToLowerInvariant()
    } finally { $hasher.Dispose() }
}

function Assert-OwnerRecovery {
    if ((Invoke-Adb get-state) -cne 'recovery') { throw 'Owner OrangeFox is required.' }
    Assert-Enforcing
    $id = @(Invoke-Adb shell -T -n 'getprop ro.boot.em.model; getprop ro.product.device; getprop ro.boot.bootloader; getprop ro.orangefox.boot; getprop ro.boot.verifiedbootstate; sha256sum /dev/block/by-name/recovery /dev/block/by-name/vbmeta')
    if ($id.Count -ne 7 -or ($id[0..4] -join '/') -cne 'SM-G998B/p3s/G998BXXSJHZC2/1/orange' -or
        $id[5] -cnotmatch "^$ownerRecoveryHash\s" -or $id[6] -cnotmatch "^$ownerVbmetaHash\s") {
        throw 'Recovery and VBMeta must match the pinned owner C2 bootstrap.'
    }
}

function Assert-Enforcing {
    $state = @(Invoke-Adb shell -T -n 'getenforce; cat /sys/fs/selinux/enforce')
    if (($state -join '/') -cne 'Enforcing/1') { throw 'Runtime SELinux enforcement could not be verified.' }
}

function Assert-PstoreMounted {
    $kind = @(Invoke-Adb shell -T -n 'stat -f -c %t /sys/fs/pstore')
    if ($kind.Count -ne 1 -or $kind[0] -notmatch '^(?:0x)?6165676c$') {
        throw 'The pstore filesystem is not mounted or readable.'
    }
}

if ($CheckRecovery) {
    Assert-OwnerRecovery
    Assert-PstoreMounted
    'The exact owner OrangeFox recovery is enforcing and pstore is mounted.'
    return
}

$evidence = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceDirectory)
$armPath = Join-Path $evidence 'arm.json'
$downloadPath = Join-Path $evidence 'download.json'

if ($Arm) {
    if (Test-Path -LiteralPath $evidence) { throw 'Choose a new evidence directory.' }
    if ($Producer -eq 'StockC2') {
        if ((Invoke-Adb get-state) -cne 'device') { throw 'Booted stock C2 must be available over ADB.' }
        $identity = @(Invoke-Adb shell -T -n 'getprop ro.product.model; getprop ro.product.vendor.device; getprop ro.bootloader; getprop ro.build.version.incremental; getprop sys.boot_completed; getprop ro.boot.verifiedbootstate; id -u')
        if (($identity -join '/') -cne 'SM-G998B/p3s/G998BXXSJHZC2/G998BXXSJHZC2/1/orange/2000') {
            throw 'The producer must be the exact booted C2 phone using its ordinary ADB shell.'
        }
        $origin = 'stock-c2-pmsg'
    } else {
        Assert-OwnerRecovery
        $origin = 'owner-orangefox-pmsg'
    }
    Assert-Enforcing
    $transport = Read-TransportId
    $bootId = Read-BootId
    New-Item -ItemType Directory -Path $evidence | Out-Null
    $marker = 'P3S_LOG_RETENTION_V1_' + [Guid]::NewGuid().ToString('N')
    $writer = 'set -eu; test "$(cat /proc/sys/kernel/random/boot_id)" = ''{0}''; test "$(getenforce)" = Enforcing; test "$(cat /sys/fs/selinux/enforce)" = 1; test -c /dev/pmsg0; test ! -L /dev/pmsg0; test -w /dev/pmsg0; printf ''%s\n'' ''{1}'' > /dev/pmsg0; printf ''PMSG_WRITE_OK\n''' -f $bootId, $marker
    if ((Invoke-Adb shell -T -n $writer) -cne 'PMSG_WRITE_OK') { throw 'The pmsg device did not accept the marker.' }
    if ((Read-BootId) -cne $bootId -or (Read-TransportId) -cne $transport) { throw 'The producer changed while the probe was armed.' }
    Write-Evidence $armPath ([ordered]@{
        schema = 1; marker = $marker; origin = $origin; producer_boot_id = $bootId
        selinux_enforcing = $true; armed_utc = [DateTime]::UtcNow.ToString('o')
        producer_transport_sha256 = $transport; sink = '/dev/pmsg0'
        recovery_profile = $recoveryProfile
    })
    'The enforcing producer accepted one marker into the RAM pmsg ring. Arm evidence saved.'
    return
}

$armed = Get-Content -Raw -LiteralPath $armPath | ConvertFrom-Json
if ($armed.schema -ne 1 -or $armed.marker -cnotmatch '^P3S_LOG_RETENTION_V1_[0-9a-f]{32}$' -or
    $armed.origin -cnotin 'stock-c2-pmsg','owner-orangefox-pmsg' -or $armed.producer_boot_id -cnotmatch $bootIdPattern -or
    $armed.selinux_enforcing -ne $true -or $armed.producer_transport_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
    $armed.recovery_profile -cne $recoveryProfile) {
    throw 'Arm evidence is invalid.'
}

if ($ObserveDownload) {
    if (Test-Path -LiteralPath $downloadPath) { throw 'This run already records Download Mode.' }
    if ((Get-FileHash -LiteralPath $samloader -Algorithm SHA256).Hash -ne 'B83B8244ECC86ECB4F5EFC08E1604214D869838CA59B329E02A34E70832D175B') {
        throw 'Unexpected Samsung detection tool.'
    }
    $mode = @(& $samloader detect --usb-backend vcom 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0 -or $mode -notmatch '(?im)^Device detected \(Download mode\)\s*$' -or
        $mode -notmatch '(?im)^\s*Model:\s*SM-G998B\s*$' -or $mode -notmatch '(?im)^\s*Bootloader Version:\s*G998BXXSJHZC2\s*$') {
        throw 'The exact SM-G998B C2 Download Mode interface could not be verified.'
    }
    $record = [ordered]@{
        schema = 1; marker = $armed.marker; mode = 'download'; model = 'SM-G998B'; bootloader = 'G998BXXSJHZC2'
        observed_utc = [DateTime]::UtcNow.ToString('o')
    }
    if ($RecoverySetup) {
        $record.recovery_setup = @{'AlreadyInstalled' = 'already-installed'; 'FlashedInDownload' = 'flashed-in-download'}[$RecoverySetup]
    }
    Write-Evidence $downloadPath $record
    'Exact SM-G998B C2 Download Mode observed. No reboot or flash was requested.'
    return
}

$observed = Get-Content -Raw -LiteralPath $downloadPath | ConvertFrom-Json
if ($observed.schema -ne 1 -or $observed.marker -cne $armed.marker -or $observed.mode -cne 'download' -or
    $observed.model -cne 'SM-G998B' -or $observed.bootloader -cne 'G998BXXSJHZC2') {
    throw 'Download Mode evidence does not match this run.'
}
Assert-OwnerRecovery
Assert-PstoreMounted
$recoveryBootId = Read-BootId
$recoveryTransport = Read-TransportId
if ($recoveryBootId -ceq $armed.producer_boot_id -or $recoveryTransport -cne $armed.producer_transport_sha256) {
    throw 'Capture requires a new boot of the same phone.'
}
$captureDir = Join-Path $evidence 'capture'
if (Test-Path -LiteralPath $captureDir) { throw 'This run already has a capture directory.' }
$names = @(Invoke-Adb shell -T -n 'ls -1 /sys/fs/pstore' | Where-Object { $_ -cmatch $recordPattern })
if ($names.Count -gt 16 -or @($names | Sort-Object -Unique).Count -ne $names.Count) {
    throw 'Unexpected pstore inventory.'
}
New-Item -ItemType Directory -Path $captureDir | Out-Null
$records = [ordered]@{}
foreach ($name in $names) {
    $remote = "/sys/fs/pstore/$name"
    $size = @(Invoke-Adb shell -T -n "test -f '$remote' && test ! -L '$remote' && stat -c %s '$remote'")
    if ($size.Count -ne 1 -or $size[0] -notmatch '^[0-9]{1,6}$' -or [long]$size[0] -gt 262144) {
        throw 'Unexpected raw pstore record size.'
    }
    $local = Join-Path $captureDir $name
    Invoke-Adb pull $remote $local | Out-Null
    $file = Get-Item -LiteralPath $local
    if ($file.Length -ne [long]$size[0]) { throw 'A pstore record changed during capture.' }
    $records[$name] = [ordered]@{
        bytes = $file.Length; sha256 = (Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
if ((Read-BootId) -cne $recoveryBootId -or (Read-TransportId) -cne $recoveryTransport) {
    throw 'The recovery session changed during capture.'
}
Assert-Enforcing
Write-Evidence (Join-Path $captureDir 'receipt.json') ([ordered]@{
    schema = 1; marker = $armed.marker; recovery = 'owner-orangefox'; recovery_boot_id = $recoveryBootId
    captured_utc = [DateTime]::UtcNow.ToString('o'); records = $records; selinux_enforcing = $true
    recovery_sha256 = $ownerRecoveryHash; vbmeta_sha256 = $ownerVbmetaHash
    recovery_profile = $recoveryProfile; pstore_mounted = $true
    recovery_transport_sha256 = $recoveryTransport
})
"Saved $($records.Count) raw pstore record(s). Run the offline verifier on the evidence directory."
