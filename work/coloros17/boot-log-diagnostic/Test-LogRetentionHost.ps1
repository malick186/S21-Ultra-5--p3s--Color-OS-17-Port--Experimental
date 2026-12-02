# Exercise the collector with in-process ADB and Samsung doubles. No device commands run.
$ErrorActionPreference = 'Stop'
$script:retentionTestProject = Split-Path -Parent $PSScriptRoot
$source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Invoke-P3sLogRetention.ps1')
$collector = [ScriptBlock]::Create($source.Replace('$project = Split-Path -Parent $PSScriptRoot',
    '$project = $script:retentionTestProject').Replace('& $adb -d', '& Mock-RetentionAdb -d').Replace(
    '& $samloader detect', '& Mock-SamsungDetect detect'))
$script:stockBoot = '3444584f-0ddd-40ec-a902-f9c71e262d9c'
$script:recoveryBoot = '632adcff-e2e2-4a81-80ba-fa4cde72d77b'
$script:phase = 'stock'
$script:enforcing = $true
$script:marked = ''
$script:writes = 0
$script:falseMode = $false
$script:serial = 'RETENTION-TEST-0001'
$script:owner = '9bb52df257d3964acdca7ae535442d6142a757151a0a1c4843507c06767804dd'
$script:vbmeta = 'fc13fc14b15adfcf5f495eb2764f679784e41a57add49dfe1dde79798059d221'
$script:pstoreMagic = '6165676c'
$script:boot = $script:stockBoot

function Mock-RetentionAdb {
    $global:LASTEXITCODE = 0
    if ($args[0] -cne '-d') { throw 'ADB must use the USB target.' }
    switch -CaseSensitive ($args[1]) {
        'get-state' { if ($script:phase -eq 'stock') { 'device' } else { 'recovery' }; return }
        'get-serialno' { $script:serial; return }
        'pull' {
            if ($args[2] -cne '/sys/fs/pstore/pmsg-ramoops-0') { throw 'Unexpected pull path.' }
            [IO.File]::WriteAllBytes($args[3], [Text.Encoding]::ASCII.GetBytes("record`n$($script:marked)`n"))
            return
        }
        'shell' {
            $command = $args[-1]
            if ($command -match '^getprop ro.product.model') {
                'SM-G998B','p3s','G998BXXSJHZC2','G998BXXSJHZC2','1','orange','2000'
            } elseif ($command -match '^getprop ro.boot.em.model') {
                'SM-G998B','p3s','G998BXXSJHZC2','1','orange',"$script:owner  /dev/block/by-name/recovery","$script:vbmeta  /dev/block/by-name/vbmeta"
            } elseif ($command -ceq 'getenforce; cat /sys/fs/selinux/enforce') {
                if ($script:enforcing) { 'Enforcing','1' } else { 'Permissive','0' }
            } elseif ($command -ceq 'stat -f -c %t /sys/fs/pstore') {
                $script:pstoreMagic
            } elseif ($command -ceq 'cat /proc/sys/kernel/random/boot_id') {
                $script:boot
            } elseif ($command -match '^set -eu; .* > /dev/pmsg0;') {
                if ($command -cnotmatch '(P3S_LOG_RETENTION_V1_[0-9a-f]{32})') { throw 'The marker is missing.' }
                $script:marked = $Matches[1]
                $script:writes++
                'PMSG_WRITE_OK'
            } elseif ($command -ceq 'ls -1 /sys/fs/pstore') {
                'pmsg-ramoops-0','unrelated.txt'
            } elseif ($command -cmatch "/sys/fs/pstore/pmsg-ramoops-0'") {
                [string]("record`n$($script:marked)`n").Length
            } else { throw "Unexpected shell command in mock: $command" }
            return
        }
        default { throw 'Unexpected ADB operation. No reboot or flash is allowed in the collector.' }
    }
}

function Mock-SamsungDetect {
    if (($args -join ' ') -cne 'detect --usb-backend vcom') { throw 'Unexpected Samsung operation.' }
    $global:LASTEXITCODE = 0
    'Device detected (Download mode)'
    if ($script:falseMode) { 'Model: SM-G998U' } else { 'Model: SM-G998B' }
    'Bootloader Version: G998BXXSJHZC2'
}

function Expect-Rejected([string] $Expected, [scriptblock] $Action) {
    try { & $Action | Out-Null }
    catch {
        if ($_.Exception.Message -like "*$Expected*") { return }
        throw
    }
    throw "Expected refusal was missing: $Expected"
}

$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$scratch = Join-Path $temp ('p3s-retention-host-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $run = Join-Path $scratch 'run'
    $script:enforcing = $false
    Expect-Rejected 'enforcement could not be verified' { & $collector -Arm -EvidenceDirectory $run }
    if ($script:writes -ne 0 -or (Test-Path -LiteralPath $run)) { throw 'A permissive producer armed the probe.' }
    $script:enforcing = $true
    & $collector -Arm -EvidenceDirectory $run
    $arm = Get-Content -Raw -LiteralPath (Join-Path $run 'arm.json') | ConvertFrom-Json
    if ($script:writes -ne 1 -or $arm.marker -cne $script:marked) { throw 'Unexpected marker write.' }
    Expect-Rejected 'new evidence directory' { & $collector -Arm -EvidenceDirectory $run }
    $script:falseMode = $true
    Expect-Rejected 'Download Mode interface could not be verified' {
        & $collector -ObserveDownload -EvidenceDirectory $run -RecoverySetup FlashedInDownload
    }
    $script:falseMode = $false
    & $collector -ObserveDownload -EvidenceDirectory $run -RecoverySetup FlashedInDownload
    $download = Get-Content -Raw -LiteralPath (Join-Path $run 'download.json') | ConvertFrom-Json
    if ($download.recovery_setup -cne 'flashed-in-download') { throw 'Recovery setup was not recorded.' }
    $script:phase = 'recovery'
    Expect-Rejected 'new boot of the same phone' { & $collector -Capture -EvidenceDirectory $run }
    $script:boot = $script:recoveryBoot
    $script:enforcing = $false
    Expect-Rejected 'enforcement could not be verified' { & $collector -Capture -EvidenceDirectory $run }
    $script:enforcing = $true
    $newHash = $script:owner
    $script:owner = 'cc339ac757e1d5962a9d2d892a949ec14837f73dffa6c90c80c994d23225d0cb'
    Expect-Rejected 'pinned owner C2 bootstrap' { & $collector -CheckRecovery }
    $script:owner = $newHash
    $script:pstoreMagic = '62656572'
    Expect-Rejected 'pstore filesystem' { & $collector -Capture -EvidenceDirectory $run }
    if (Test-Path -LiteralPath (Join-Path $run 'capture')) { throw 'An unmounted pstore produced a capture.' }
    $script:pstoreMagic = '6165676c'
    & $collector -CheckRecovery
    $script:serial = 'RETENTION-TEST-DIFFERENT'
    Expect-Rejected 'new boot of the same phone' { & $collector -Capture -EvidenceDirectory $run }
    $script:serial = 'RETENTION-TEST-0001'
    & $collector -Capture -EvidenceDirectory $run
    $capture = Get-Content -Raw -LiteralPath (Join-Path $run 'capture/receipt.json') | ConvertFrom-Json
    if ($capture.recovery_boot_id -cne $script:recoveryBoot -or
        $capture.recovery_transport_sha256 -cne $arm.producer_transport_sha256 -or
        $capture.recovery_profile -cne 'c2-orangefox-enforcing-startup' -or $capture.pstore_mounted -ne $true -or
        $capture.records.'pmsg-ramoops-0'.bytes -lt $arm.marker.Length -or $script:writes -ne 1) {
        throw 'The raw capture does not match the armed run.'
    }
    'PASS. One RAM marker write, exact Download observation, verified raw capture, and invalid-state checks.'
} finally {
    $resolved = (Resolve-Path -LiteralPath $scratch).Path
    if ($resolved.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase) -and
        $resolved -eq $scratch -and (Split-Path -Leaf $resolved) -match '^p3s-retention-host-test-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
