param(
    [Parameter(Mandatory)][string]$Project,
    [switch]$ReadExistingEvidence
)
$ErrorActionPreference = 'Stop'

$release = Join-Path $Project 'release-signing'
$scratch = Join-Path $release 'owner-recovery'
$adb = Join-Path $Project 'tools/platform-tools/adb.exe'
$bootstrap = Get-Content -Raw -LiteralPath (Join-Path $release 'owner-recovery-bootstrap/bootstrap-receipt.json') | ConvertFrom-Json
$ring = Get-Content -Raw -LiteralPath (Join-Path $scratch 'owner-recovery-readback.json') | ConvertFrom-Json
$smoke = Get-Content -Raw -LiteralPath (Join-Path $scratch 'owner-recovery-smoke.json') | ConvertFrom-Json

function Invoke-RecoveryAdb {
    $lines = & $adb -d @args
    if ($LASTEXITCODE -ne 0) { throw 'ADB failed during recovery verification' }
    $lines
}

function DeviceHash([string]$RemotePath) {
    $line = Invoke-RecoveryAdb shell -T -n "sha256sum '$RemotePath'"
    if ("$line" -notmatch '^([a-f0-9]{64})\s') { throw "Invalid recovery hash for $RemotePath" }
    $Matches[1]
}

$identity = @(Invoke-RecoveryAdb shell -T -n 'getprop ro.boot.em.model; getprop ro.product.device; getprop ro.boot.bootloader; getprop ro.boot.verifiedbootstate; getprop ro.orangefox.boot; getprop ro.orangefox.release.version' | ForEach-Object { $_.Trim() })
if ($identity.Count -ne 6 -or ($identity[0..4] -join '/') -ne 'SM-G998B/p3s/G998BXXSJHZC2/orange/1' -or !$identity[5]) {
    throw 'The live USB target is not OrangeFox on the expected unlocked SM-G998B C2'
}
if ((DeviceHash '/dev/block/by-name/recovery') -ne $bootstrap.recovery_sha256 -or
    (DeviceHash '/dev/block/by-name/vbmeta') -ne $bootstrap.root_vbmeta_sha256 -or
    (DeviceHash '/system/etc/security/otacerts.zip') -ne $ring.owner_trust_store_sha256) {
    throw 'The on-device recovery, VBMeta or public keyring differs from the verified bootstrap'
}

if (!$ReadExistingEvidence) {
    Invoke-RecoveryAdb shell -T -n 'fox set tw_signed_zip_verify 1' | Out-Null
}
foreach ($verdict in 'tampered','check') {
    $name = "p3s-owner-signature-$verdict.zip"
    $remote = "/tmp/$name"
    $expected = if ($verdict -eq 'tampered') { $smoke.tampered_zip_sha256 } else { $smoke.positive_zip_sha256 }
    if (!$ReadExistingEvidence) {
        Invoke-RecoveryAdb push -Z (Join-Path $scratch $name) $remote | Out-Null
    }
    if ((DeviceHash $remote) -ne $expected) { throw 'The device copy failed hash verification' }
    $firstLine = 0
    if (!$ReadExistingEvidence) {
        $firstLine = @(Invoke-RecoveryAdb shell -T -n 'cat /tmp/recovery.log').Count
        $null = & $adb -d shell -T -n "fox install '$remote'"
    }
    $rawLog = (Invoke-RecoveryAdb shell -T -n 'cat /tmp/recovery.log' |
        Select-Object -Skip $firstLine) -join [Environment]::NewLine
    $start = $rawLog.LastIndexOf("Installing ZIP file '$remote'")
    if ($start -lt 0) { throw "The recovery log is missing the test for $name" }
    $end = $rawLog.IndexOf('Done processing script file', $start)
    if ($end -lt 0) { throw "The recovery log has no completed entry for $name" }
    $newLog = $rawLog.Substring($start, $end - $start)
    if ($newLog -notmatch 'Verifying ZIP signature') { throw "Signature verification did not run for $name" }
    if ($verdict -eq 'tampered') {
        if ($newLog -notmatch '(?i)zip signature verification failed' -or $newLog -match $smoke.expected_success_marker) {
            throw 'The live recovery did not reject the tampered signature'
        }
    } else {
        if ($newLog -notmatch '(?i)zip signature verified successfully|zip signature verification successful|whole-file signature verified') {
            throw 'The live recovery did not accept the owner signature'
        }
        $printed = $newLog -match $smoke.expected_success_marker
        $preinstallError = if (!$printed) {
            if ($newLog -match 'Failed to unmount Vendor') { 'Failed to unmount Vendor' }
            else { 'The print-only updater did not run' }
        }
    }
}

[ordered]@{
    model = $identity[0]
    codename = $identity[1]
    samsung_build = $identity[2]
    verified_boot_state = $identity[3]
    recovery_release = $identity[5]
    owner_certificate_sha256 = $smoke.certificate_sha256
    owner_keyring_sha256 = $ring.owner_trust_store_sha256
    owner_recovery_accepted = $true
    tampered_signature_rejected = $true
    owner_signed_print_script_executed = $printed
    post_signature_install_error = $preinstallError
    raw_recovery_partition_sha256 = $bootstrap.recovery_sha256
    bootstrap_top_vbmeta_sha256 = $bootstrap.root_vbmeta_sha256
    scope = 'Direct live readback and print-only recovery tests. No ColorOS partition install.'
} | ConvertTo-Json | Tee-Object -FilePath (Join-Path $scratch 'live-owner-recovery.json')
