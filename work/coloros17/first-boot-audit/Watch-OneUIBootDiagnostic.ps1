param(
    [Parameter(Mandatory)][ValidateSet('OneUIControl','BootDiagnostic')][string]$Phase,
    [Parameter(Mandatory)][string]$TraceFile,
    [Parameter(Mandatory)][string]$AndroidReceipt,
    [switch]$StartFromRecovery,
    [ValidateRange(20,900)][int]$Seconds = 300
)

$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$adb = Join-Path $project 'tools/platform-tools/adb.exe'
$samloader = Join-Path $project 'tools/samloader-2.2.0/samloader.exe'
$expectedBoot = @{
    OneUIControl = '31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9'
    BootDiagnostic = '4b1864844bb2724280950dcc263c4133d70cf4ac16509f645c1094f20ac13159'
}[$Phase]
$expectedKernelNote = @{
    OneUIControl = 'd6a69a3bea21f564237c062bf52add888bd3bef7'
    BootDiagnostic = '02b48cb5f9c69fd9718a21131ae9800beb9af665'
}[$Phase]
$watch = [Diagnostics.Stopwatch]::StartNew()

function Record([string]$State, [string[]]$Products = @()) {
    [ordered]@{
        utc = [DateTime]::UtcNow.ToString('o')
        phase = $Phase
        elapsed_seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 2)
        state = $State
        samsung_usb_product_ids = @($Products)
    } | ConvertTo-Json -Compress | Add-Content -LiteralPath $TraceFile -Encoding utf8
    $State
}

$androidProbe = @'
for key in ro.product.vendor.model ro.product.vendor.device ro.bootloader ro.build.version.release ro.build.version.sdk ro.build.version.incremental ro.build.version.oneui sys.boot_completed sys.user.0.ce_available; do
    printf '%s=%s\n' "$key" "$(getprop "$key")"
done
printf 'selinux=%s\n' "$(getenforce)"
printf 'kernel=%s\n' "$(uname -r)"
printf 'boot_id=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
printf 'kernel_notes=%s\n' "$(od -An -v -tx1 /sys/kernel/notes 2>/dev/null | tr -d '[:space:]')"
'@

if ($StartFromRecovery) {
    $state = (& $adb -d get-state)
    if ($LASTEXITCODE -or $state -ne 'recovery') { throw 'Expected recovery ADB before normal reboot.' }
    $hash = & $adb -d shell -T -n 'sha256sum /dev/block/by-name/boot'
    if ($LASTEXITCODE -or ($hash -split '\s+')[0] -ne $expectedBoot) { throw 'Recovery BOOT hash differs from the selected trial.' }
    & $adb -d reboot
    if ($LASTEXITCODE) { throw 'The normal reboot request failed.' }
    $watch.Restart()
    Record 'normal_reboot_requested_from_verified_boot'
}

$previous = ''
$leftRecovery = !$StartFromRecovery
do {
    $transport = ((& $adb -d get-state 2>&1) -join ' ').Trim()
    $products = @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.InstanceId -match '(?i)VID_04E8&PID_([0-9A-F]{4})') { $Matches[1].ToUpperInvariant() }
    } | Sort-Object -Unique)
    $state = switch -Regex ($transport) {
        '^device$' { 'android_adb_available'; break }
        '^recovery$' { 'recovery_adb_available'; break }
        'unauthorized' { 'android_adb_needs_owner_approval'; break }
        'offline' { 'adb_offline'; break }
        default { if ('685D' -in $products) { 'download_usb_candidate' } else { 'adb_unavailable' } }
    }
    $transition = "$state|$($products -join ',')"
    if ($transition -ne $previous) { Record $state $products; $previous = $transition }
    if ($state -ne 'recovery_adb_available') { $leftRecovery = $true }

    if ($state -eq 'android_adb_available') {
        $values = [ordered]@{}
        $rows = @(& $adb -d shell -T -n ($androidProbe -replace "`r",'') 2>$null)
        if ($LASTEXITCODE -eq 0) {
            foreach ($row in $rows) {
                if ($row -match '^([^=]+)=(.*)$') { $values[$Matches[1]] = $Matches[2] }
            }
            if ($values['sys.boot_completed'] -eq '1') {
                $notes = $values['kernel_notes']
                $noteMatch = if ($notes) { $notes.Contains("040000001400000003000000474e5500$expectedKernelNote") }
                $matchingAndroid = ($values['ro.product.vendor.model'] -eq 'SM-G998B' -and
                    $values['ro.product.vendor.device'] -eq 'p3s' -and
                    $values['ro.bootloader'] -eq 'G998BXXSJHZC2' -and
                    $values['ro.build.version.release'] -eq '17' -and
                    $values['ro.build.version.sdk'] -eq '37' -and
                    $values['ro.build.version.incremental'] -eq 'S942BXXU5CZJJ' -and
                    $values['ro.build.version.oneui'] -eq '90500' -and
                    $values['kernel'] -eq '5.4.304-Floppy-v1.1.2-KN-g113ce9d986f7-dirty' -and $noteMatch -ne $false)
                $values.Remove('kernel_notes')
                [ordered]@{
                    utc = [DateTime]::UtcNow.ToString('o')
                    phase = $Phase
                    expected_prereboot_boot_sha256 = $expectedBoot
                    expected_kernel_build_id = $expectedKernelNote
                    kernel_build_id_matched = $noteMatch
                    expected_one_ui_booted = $matchingAndroid
                    selinux_enforcing = $values['selinux'] -eq 'Enforcing'
                    android = $values
                } | ConvertTo-Json -Depth 4 | Tee-Object -FilePath $AndroidReceipt
                if (!$matchingAndroid) { Record 'boot_completed_with_unexpected_android' $products; exit 6 }
                if ($values['selinux'] -ne 'Enforcing') { Record 'one_ui_booted_without_enforcing' $products; exit 7 }
                Record 'one_ui_boot_completed_selinux_enforcing' $products
                exit 0
            }
        }
    } elseif ($state -eq 'download_usb_candidate') {
        $mode = ((& $samloader detect --usb-backend vcom 2>$null) -join "`n")
        if ($LASTEXITCODE -eq 0 -and $mode -match '(?im)^Device detected \(Download mode\)\s*$' -and
            $mode -match '(?im)^\s*Model:\s*SM-G998B\s*$' -and
            $mode -match '(?im)^\s*Bootloader Version:\s*G998BXXSJHZC2\s*$') {
            Record 'exact_c2_download_mode' $products
            exit 3
        }
    } elseif ($state -eq 'recovery_adb_available' -and $leftRecovery) {
        Record 'normal_boot_returned_to_recovery' $products
        exit 4
    }
    Start-Sleep -Seconds 3
} while ($watch.Elapsed.TotalSeconds -lt $Seconds)
Record 'android_boot_not_verified_within_window'
exit 5
