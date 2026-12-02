param(
    [Parameter(Mandatory)][string]$FlashReceipt,
    [Parameter(Mandatory)][string]$TraceFile,
    [ValidateRange(15,600)][int]$Seconds = 180,
    [ValidateSet('OrangeFox','TWRP')][string]$Recovery = 'OrangeFox',
    [ValidateSet('RC3','RC4','RC5','RC6','RC7')][string]$Release = 'RC3'
)

$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$adb = Join-Path $project 'tools/platform-tools/adb.exe'
$samloader = Join-Path $project 'tools/samloader-2.2.0/samloader.exe'
$capture = Get-Content -Raw -LiteralPath $FlashReceipt | ConvertFrom-Json
if (Test-Path -LiteralPath $TraceFile) { throw 'Choose an unused first-boot trace path.' }
$expected = switch ($Release) {
    'RC3' { @{ Revision = 4; Boot = '2822240e72f8ccea1a0b15f5a26d151702184a31c434a130c3063ec945d61766' } }
    'RC4' { @{ Revision = 5; Boot = '0830eba48438b88e7362129e2965f4f137b3aee0431cf3c7a67f06ba09b9573b' } }
    'RC5' { @{ Revision = 6; Boot = 'f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354' } }
    'RC6' { @{ Revision = 7; Boot = 'f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354' } }
    'RC7' { @{ Revision = 8; Boot = 'df3215116c4f9977e2ef7f1bfddb847b099d61c7ba7d7988ca74bb1c2eca01cd' } }
}
$releaseTag = $Release.ToLowerInvariant()
$scope = 'owner-unlocked-legacy-c2-' + $releaseTag
$expectedV5 = 'b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95'
if (!$capture.ready_to_boot -or $capture.model -ne 'SM-G998B' -or $capture.installer_revision -ne $expected.Revision -or
    $capture.scope -ne $scope -or $capture.physical_partitions.boot.actual -ne $expected.Boot -or
    ($Release -in 'RC4','RC5','RC6','RC7' -and $Recovery -ne 'OrangeFox') -or
    ($Release -in 'RC6','RC7' -and $capture."${releaseTag}_policy_sha256" -ne $expectedV5) -or
    ($Release -eq 'RC7' -and ($capture.rc7_fatal_init_target -ne 'recovery' -or
        $capture.rc7_init_parser_sha256 -ne 'bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee' -or
        $capture.rc7_vendor_default_prop_sha256 -ne 'ec9f1266683cff61ce8315b05cc3e29ba3e962c907c8dd43d664aab95bb67eb4'))) {
    throw "The live flash receipt did not confirm the intended $Release install."
}
$recoveryProperty = if ($Recovery -eq 'TWRP') { 'ro.twrp.version' } else { 'ro.orangefox.boot' }
$recoveryValue = if ($Recovery -eq 'TWRP') { '3.7.1_12-Chiclet_v2' } else { '1' }
$liveRecovery = (@(& $adb -d shell -T -n "getprop ro.boot.em.model; getprop ro.boot.bootloader; getprop $recoveryProperty") -join '|')
if ($LASTEXITCODE -ne 0 -or $liveRecovery -ne "SM-G998B|G998BXXSJHZC2|$recoveryValue") {
    throw 'The attached recovery target changed.'
}

if ($Release -eq 'RC7') {
    $tracePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TraceFile)
    $traceDirectory = Split-Path $tracePath -Parent
    $logBase = [IO.Path]::GetFileNameWithoutExtension($tracePath) -replace '-first-boot-transport$', ''
    $prebootLogs = Join-Path $traceDirectory "$logBase-preboot-logs"
    $failedBootLogs = Join-Path $traceDirectory "$logBase-failure-logs"
    if (Test-Path -LiteralPath $failedBootLogs) { throw 'Choose a trace path with an unused boot-log destination.' }
    $captureLogs = Join-Path $PSScriptRoot 'Capture-P3sBootLogs.ps1'
    & $captureLogs -Phase BeforeRC7 -OutputDirectory $prebootLogs | Out-Null
    $baseline = Get-Content -Raw -LiteralPath (Join-Path $prebootLogs 'boot-log-capture.json') | ConvertFrom-Json
    if (!$baseline.pstore_list_readable -or !$baseline.captured.'recovery.log') {
        throw 'The RC7 preboot capture could not verify access to pstore and the recovery log.'
    }
}

$timer = [Diagnostics.Stopwatch]::StartNew()
function Write-Observation([string]$State, [string[]]$ProductIds = @()) {
    [ordered]@{
        observed_at_utc = [DateTime]::UtcNow.ToString('o')
        elapsed_seconds = [Math]::Round($timer.Elapsed.TotalSeconds, 2)
        state = $State
        samsung_usb_product_ids = @($ProductIds)
    } | ConvertTo-Json -Depth 3 -Compress | Add-Content -LiteralPath $TraceFile -Encoding utf8
    $State
}

Write-Observation 'normal_reboot_requested_from_verified_recovery'
& $adb -d reboot
if ($LASTEXITCODE -ne 0) { throw 'Recovery did not accept the normal reboot request.' }
$previous = ''
$leftRecovery = $false
while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
    $adbState = (@(& $adb -d get-state 2>&1) -join ' ').Trim()
    $code = $LASTEXITCODE
    $usb = @(Get-PnpDevice -PresentOnly | ForEach-Object {
        if ($_.InstanceId -match '(?i)VID_04E8&PID_([0-9A-F]{4})') { $Matches[1].ToUpperInvariant() }
    } | Sort-Object -Unique)
    $state = switch -Regex ($adbState) {
        '^device$' { if ($code -eq 0) { 'android_adb_present' }; break }
        '^recovery$' { if ($code -eq 0) { 'recovery_adb_present' }; break }
        'unauthorized' { 'android_adb_unauthorized'; break }
        'offline' { 'adb_offline'; break }
        default { if ('685D' -in $usb) { 'samsung_download_usb_candidate' } else { 'adb_unavailable' } }
    }
    $transition = "$state|$($usb -join ',')"
    if ($transition -ne $previous) { Write-Observation $state $usb; $previous = $transition }
    if ($state -ne 'recovery_adb_present') { $leftRecovery = $true }

    if ($state -eq 'android_adb_present') {
        $boot = (& $adb -d shell -T -n 'getprop sys.boot_completed' 2>$null)
        if ($LASTEXITCODE -eq 0 -and "$boot".Trim() -eq '1') {
            Write-Observation 'android_boot_completed' $usb
            exit 0
        }
    } elseif ($state -eq 'samsung_download_usb_candidate') {
        $mode = ((@(& $samloader detect --usb-backend vcom 2>$null)) -join "`n")
        if ($LASTEXITCODE -eq 0 -and $mode -match '(?im)^Device detected \(Download mode\)\s*$' -and
            $mode -match '(?im)^\s*Model:\s*SM-G998B\s*$' -and
            $mode -match '(?im)^\s*Bootloader Version:\s*G998BXXSJHZC2\s*$') {
            Write-Observation 'exact_sm_g998b_c2_download_mode' $usb
            exit 3
        }
    } elseif ($state -eq 'android_adb_unauthorized') {
        exit 2
    } elseif ($state -eq 'recovery_adb_present' -and $leftRecovery) {
        Write-Observation 'normal_boot_returned_to_recovery' $usb
        if ($Release -eq 'RC7') {
            try {
                & $captureLogs -Phase AfterFailedRC7 -OutputDirectory $failedBootLogs | Out-Null
                Write-Observation 'rc7_recovery_logs_captured' $usb
            } catch {
                Write-Observation 'rc7_recovery_log_capture_failed' $usb
                Write-Warning $_.Exception.Message
            }
        }
        exit 4
    }
    Start-Sleep -Milliseconds 900
}
Write-Observation 'boot_not_confirmed_within_observation_window'
exit 5
