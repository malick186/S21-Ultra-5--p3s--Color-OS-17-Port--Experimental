param([Parameter(Mandatory)][string]$OutputDirectory, [switch]$UseVerifiedUpdater)

$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$adb = Join-Path $project 'tools/platform-tools/adb.exe'
$trial = Join-Path $project 'rc4-boot-diagnostic/live-trial'
$control = Get-Content -Raw -LiteralPath (Join-Path $OutputDirectory 'SM-G998B-OneUI-Stability-1.3-RC1-android.json') | ConvertFrom-Json
if ($control.phase -ne 'OneUIControl' -or !$control.expected_one_ui_booted -or !$control.selinux_enforcing -or
    $control.android.'sys.boot_completed' -ne '1' -or !$control.android.boot_id) {
    throw 'The exact One UI control must first finish normal boot with SELinux enforcing.'
}

$package = Join-Path $OutputDirectory 'SM-G998B-C2-BOOT-diagnostic-kernel-only-install-owner-signed.zip'
$proof = Get-Content -Raw -LiteralPath "$package.receipt.json" | ConvertFrom-Json
$before = '31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9'
$after = '4b1864844bb2724280950dcc263c4133d70cf4ac16509f645c1094f20ac13159'
if ($proof.expected_boot_before_sha256 -ne $before -or $proof.expected_boot_after_sha256 -ne $after -or
    $proof.persistent_write_partitions.Count -ne 1 -or $proof.persistent_write_partitions[0] -ne 'boot' -or
    $proof.signer.certificate_sha256 -ne '98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57' -or
    !$proof.official_openssl_detached_cms_verified_with_exact_owner_certificate -or
    (Get-FileHash -LiteralPath $package).Hash -ine $proof.archive_sha256) {
    throw 'BOOT diagnostic archive or owner evidence mismatch.'
}

& (Join-Path $project 'release-signing/Enter-P3sSideload.ps1') -Project $project -PrepareOnly -OneUIControl
$keyring = & $adb -d shell -T -n 'sha256sum /system/etc/security/otacerts.zip'
if ($LASTEXITCODE -or $keyring -notmatch '^6bdf6882a2b50c7ce4292cbc1249b898eeba8f9b2fca7537af71270d06f6ef92\s') {
    throw 'Owner OrangeFox certificate set no longer matches.'
}

$pstore = Join-Path $trial 'before-diagnostic-pstore'
New-Item -ItemType Directory -Path $pstore -Force | Out-Null
$records = @(& $adb -d shell -T -n 'ls -1 /sys/fs/pstore 2>/dev/null')
foreach ($entry in $records) {
    if ($entry -match '^[a-z0-9][a-z0-9_.-]*-ramoops[a-z0-9_.-]*$') {
        & $adb -d pull "/sys/fs/pstore/$entry" (Join-Path $pstore $entry)
        if ($LASTEXITCODE) { throw "Could not archive pstore record $entry before the diagnostic." }
    }
}

function Copy-ZipMember([string]$Member, [string]$Destination) {
    $zip = [IO.Compression.ZipFile]::OpenRead($package)
    try {
        $stream = $zip.GetEntry($Member).Open()
        try {
            $file = [IO.File]::Open($Destination, [IO.FileMode]::Create)
            try { $stream.CopyTo($file) } finally { $file.Dispose() }
        } finally { $stream.Dispose() }
    } finally { $zip.Dispose() }
}

$helper = Join-Path $trial 'p3s-boot-diagnostic-check.sh'
Copy-ZipMember 'p3s-boot-diagnostic-check.sh' $helper
& $adb -d push -Z $helper '/tmp/oneui-live-boot-preflight.sh'
if ($LASTEXITCODE) { throw 'Could not transfer the read-only BOOT preflight.' }
$remote = & $adb -d shell -T -n 'sha256sum /tmp/oneui-live-boot-preflight.sh'
if ($LASTEXITCODE -or ($remote -split '\s+')[0] -ine (Get-FileHash -LiteralPath $helper).Hash) { throw 'BOOT preflight SHA mismatch.' }
& $adb -d shell -T -n '/sbin/sh /tmp/oneui-live-boot-preflight.sh check'
if ($LASTEXITCODE) { throw 'BOOT-only preflight rejected the actual partition state. No BOOT changes were requested.' }

$remotePackage = '/tmp/oneui-rc4-kernel-only-owner-signed.zip'
& $adb -d push -Z $package $remotePackage
if ($LASTEXITCODE) { throw 'Could not transfer the owner-signed diagnostic.' }
$remote = & $adb -d shell -T -n "sha256sum '$remotePackage'"
if ($LASTEXITCODE -or ($remote -split '\s+')[0] -ne $proof.archive_sha256) { throw 'Recovery ZIP SHA mismatch.' }
$recoveryTail = Join-Path $trial 'boot-diagnostic-install-recovery-tail.log'
$installLine = '(?im)^(?:I:)?Installing ZIP file ' + [regex]::Escape("'$remotePackage'") + '\s*$'
if ($UseVerifiedUpdater) {
    $raw = (@(& $adb -d shell -T -n 'cat /tmp/recovery.log')) -join "`n"
    if ($LASTEXITCODE) { throw 'Cannot verify the owner-signed OrangeFox attempt in this boot session.' }
    $matches = [regex]::Matches($raw, $installLine)
    if (!$matches.Count) { throw 'Recovery has no signature record for the exact current archive.' }
    $start = $matches[$matches.Count - 1].Index
    $end = $raw.IndexOf('Done processing script file', $start, [StringComparison]::OrdinalIgnoreCase)
    $entry = if ($end -gt $start) { $raw.Substring($start, $end - $start) } else { $raw.Substring($start) }
    if ($entry -notmatch 'ZIP signature verified successfully' -or $entry -notmatch 'Failed to unmount Vendor' -or
        $entry -match 'P3S_BOOT_DIAGNOSTIC_INSTALL_VERIFIED|script succeeded:') {
        throw 'The signed recovery attempt must have stopped at Vendor before executing the updater.'
    }
    $entry | Set-Content -LiteralPath $recoveryTail -Encoding utf8

    $binary = Join-Path $trial 'oneui-diagnostic-update-binary'
    $expectedBinary = '28378c9dcae8a0e6035e5f90e66c2a128eab3cce2982e43aa33424542507664a'
    Copy-ZipMember 'META-INF/com/google/android/update-binary' $binary
    if ((Get-FileHash -LiteralPath $binary).Hash -ine $expectedBinary) { throw 'The signed package updater binary does not match.' }
    & $adb -d push -Z $binary '/tmp/oneui-diagnostic-update-binary'
    if ($LASTEXITCODE) { throw 'Could not stage the signed package updater binary in recovery RAM.' }
    $remote = & $adb -d shell -T -n 'sha256sum /tmp/oneui-diagnostic-update-binary'
    if ($LASTEXITCODE -or ($remote -split '\s+')[0] -ne $expectedBinary) { throw 'Updater binary hash mismatch in recovery RAM.' }
    $console = Join-Path $trial 'boot-diagnostic-direct-updater.log'
    & $adb -d shell -T -n "chmod 0700 /tmp/oneui-diagnostic-update-binary && /tmp/oneui-diagnostic-update-binary 3 1 '$remotePackage'" 2>&1 |
        Tee-Object -FilePath $console
    if ($LASTEXITCODE -or (Get-Content -Raw -LiteralPath $console) -notmatch 'P3S_BOOT_DIAGNOSTIC_INSTALL_VERIFIED') {
        throw 'The verified updater did not report a successful BOOT write and readback.'
    }
    $installMethod = 'signed_zip_updater_after_orangefox_signature_verification'
} else {
    & $adb -d shell -T -n "fox install '$remotePackage'" 2>&1 | Tee-Object -FilePath (Join-Path $trial 'boot-diagnostic-install-console.log')
    if ($LASTEXITCODE) { throw 'Diagnostic recovery command failed.' }
    $raw = (@(& $adb -d shell -T -n 'cat /tmp/recovery.log')) -join "`n"
    if ($LASTEXITCODE) { throw 'Could not capture recovery log after diagnostic install.' }
    $matches = [regex]::Matches($raw, $installLine)
    if (!$matches.Count) { throw 'Recovery did not record the exact staged diagnostic ZIP.' }
    $newLog = $raw.Substring($matches[$matches.Count - 1].Index)
    $newLog | Set-Content -LiteralPath $recoveryTail -Encoding utf8
    if ($newLog -notmatch 'ZIP signature verified successfully' -or
        $newLog -notmatch 'P3S_BOOT_DIAGNOSTIC_INSTALL_VERIFIED' -or $newLog -notmatch 'script succeeded:' -or
        $newLog -match '(?i)error installing zip|failed to unmount|BOOT partition readback failed') {
        throw 'Recovery did not record a verified owner signature and a successful diagnostic write.'
    }
    $installMethod = 'orangefox_signed_local_zip'
}

$expected = [ordered]@{boot=$after}
foreach ($part in $proof.expected_nonboot_sha256.PSObject.Properties) { $expected[$part.Name] = $part.Value }
$hashes = [ordered]@{}
foreach ($part in $expected.Keys) {
    $line = & $adb -d shell -T -n "sha256sum /dev/block/by-name/$part"
    if ($LASTEXITCODE -or ($line -split '\s+')[0] -ne $expected[$part]) { throw "Diagnostic readback mismatch for $part." }
    $hashes[$part] = ($line -split '\s+')[0]
}
[ordered]@{
    phase = 'diagnostic_before_first_boot'
    model = 'SM-G998B'
    bootloader = 'G998BXXSJHZC2'
    utc = [DateTime]::UtcNow.ToString('o')
    owner_signature_verified = $true
    install_method = $installMethod
    installer_success_verified = $true
    persistent_write_partitions = @('boot')
    previous_one_ui_boot_id = $control.android.boot_id
    partitions = $hashes
} | ConvertTo-Json -Depth 4 | Tee-Object -FilePath (Join-Path $OutputDirectory 'SM-G998B-RC4-BOOT-diagnostic-live-flash.json')
