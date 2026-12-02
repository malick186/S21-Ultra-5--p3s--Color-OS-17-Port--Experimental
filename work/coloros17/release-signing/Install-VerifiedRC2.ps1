param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Proof,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedArchiveSha256,
    [ValidateSet('RC2','RC3','RC4','RC5','RC6','RC7')][string]$Release = 'RC2',
    [ValidateSet('OrangeFox','TWRP')][string]$Recovery = 'OrangeFox',
    [switch]$ManualSideload,
    [switch]$VerifyOnly
)

$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$work = Join-Path $PSScriptRoot 'owner-recovery'
$adb = Join-Path $project 'tools/platform-tools/adb.exe'
$owner = '98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57'
$normalizedBoot = '9d405a0c06e14403bff0a260d51833121877e0812d105eaac99278ebdbc05642'
$lanes = @{
    RC2 = @{
        Scope = 'owner-unlocked-legacy-c2-rc2'
        Revision = 3
        Boot = 'a833803fa2a366107df317ec6ae53146e9b8a7458af09dd9b8b9a062d27b1207'
        Marker = 'P3S_OWNER_ROM_RC2_PREFLIGHT_CLEAR'
        Log = 'rc2-rom-sideload-live.log'
    }
    RC3 = @{
        Scope = 'owner-unlocked-legacy-c2-rc3'
        Revision = 4
        Boot = '2822240e72f8ccea1a0b15f5a26d151702184a31c434a130c3063ec945d61766'
        Marker = 'P3S_OWNER_ROM_RC3_PREFLIGHT_CLEAR'
        Log = 'rc3-rom-sideload-live.log'
    }
    RC4 = @{
        Scope = 'owner-unlocked-legacy-c2-rc4'
        Revision = 5
        Boot = '0830eba48438b88e7362129e2965f4f137b3aee0431cf3c7a67f06ba09b9573b'
        Marker = 'P3S_OWNER_ROM_RC4_PREFLIGHT_CLEAR'
        Log = 'rc4-rom-sideload-live.log'
    }
    RC5 = @{
        Scope = 'owner-unlocked-legacy-c2-rc5'
        Revision = 6
        Boot = 'f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354'
        Marker = 'P3S_OWNER_ROM_RC5_PREFLIGHT_CLEAR'
        Log = 'rc5-rom-sideload-live.log'
    }
    RC6 = @{
        Scope = 'owner-unlocked-legacy-c2-rc6'
        Revision = 7
        Boot = 'f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354'
        Marker = 'P3S_OWNER_ROM_RC6_PREFLIGHT_CLEAR'
        Log = 'rc6-rom-sideload-live.log'
    }
    RC7 = @{
        Scope = 'owner-unlocked-legacy-c2-rc7'
        Revision = 8
        Boot = 'df3215116c4f9977e2ef7f1bfddb847b099d61c7ba7d7988ca74bb1c2eca01cd'
        Marker = 'P3S_OWNER_ROM_RC7_PREFLIGHT_CLEAR'
        Log = 'rc7-rom-sideload-live.log'
    }
}
$lane = $lanes[$Release]
if ($Recovery -eq 'TWRP') {
    if ($Release -ne 'RC3') { throw 'The owner TWRP installer requires RC3.' }
    $lane.Marker = 'P3S_OWNER_ROM_RC3_TWRP_PREFLIGHT_CLEAR'
    $lane.Log = 'rc3-twrp-rom-sideload-live.log'
}
$package = Get-Item -LiteralPath $Archive
$certified = Get-Content -Raw -LiteralPath $Proof | ConvertFrom-Json
$receipt = Get-Content -Raw -LiteralPath "$($package.FullName).receipt.json" | ConvertFrom-Json
if ($certified.model -ne 'SM-G998B' -or $certified.scope -ne $lane.Scope -or
    $certified.installer_revision -ne $lane.Revision -or $certified.avb_flags -ne 2 -or
    $certified.archive -ne $package.Name -or $certified.archive_bytes -ne $package.Length -or
    $certified.archive_sha256 -ne $ExpectedArchiveSha256 -or
    $certified.owner_certificate_sha256_der -ne $owner -or
    !$certified.official_openssl_detached_cms_verified_with_exact_owner_certificate -or
    $receipt.model -ne 'SM-G998B' -or $receipt.scope -ne $certified.scope -or
    $receipt.installer_revision -ne $lane.Revision -or $receipt.vbmeta_flags -ne 2 -or
    !$receipt.recovery_installer_included -or !$receipt.all_payloads_verified_in_zip -or
    @($receipt.partitions.PSObject.Properties).Count -ne 18 -or
    $receipt.partitions.boot.sha256 -ne $lane.Boot) {
    throw "The complete $Release installer failed the exact archive and signature proof checks."
}

if ($Recovery -eq 'TWRP') {
    $bootstrap = $receipt.expected_before_writes
    $rc3Archive = '64172efc95c30be7ac6ebb594320e5342782b85f97c598593067e122e3b3f0a8'
    $twrpGuard = 'a05a25480b86789b29e6de2ba811f6d2c4d83b38f81d5eec883d2f87ccde731a'
    if ($package.Name -ne 'SM-G998B-ColorOS-17.0.1.203-RC3-TWRP-owner-signed.zip' -or
        $certified.payload_partitions -ne 18 -or $receipt.signer.certificate_sha256 -ne $owner -or
        $certified.recovery_flavor -ne 'twrp' -or $receipt.recovery_flavor -ne 'twrp' -or
        $receipt.twrp_version -ne '3.7.1_12-Chiclet_v2' -or
        $certified.source_rc3_archive_sha256 -ne $rc3Archive -or $receipt.source_rc3_archive_sha256 -ne $rc3Archive -or
        $certified.recovery_guard_sha256 -ne $twrpGuard -or $receipt.recovery_guard_sha256 -ne $twrpGuard -or
        $bootstrap.boot -ne '28818995d6c3060df19602a0104c2c7dac9861f31f2620f9dab8466e6cdf51a1' -or
        $bootstrap.vendor_boot -ne 'f5b18d6b18230702cef98d80f4543a0f452cddb5829310b3acdafd6d600a60b5' -or
        $bootstrap.dtbo -ne 'f7c96bf0fb7dc67c82c05c7ed02cc74aa40e5f1f8ae68f2b6b47cc38e556dd34' -or
        $bootstrap.vbmeta_system -ne '5be409f10bace1c3bf68410ae48f9fa3f978750640a44f204d4817c687e7338f' -or
        $bootstrap.recovery -ne '58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01' -or
        $bootstrap.vbmeta -ne 'fc13fc14b15adfcf5f495eb2764f679784e41a57add49dfe1dde79798059d221' -or
        !$receipt.rc3_boot_delivery.kernel_forces_selinux_enforcing) {
        throw 'The RC3 TWRP installer failed the clean-C2, owner key, or enforcing BOOT checks.'
    }
} elseif ($Release -eq 'RC2') {
    if ($certified.preflight_boot_guard.guard_revision -ne 2 -or
        $certified.preflight_boot_guard.expected_full_boot_sha256 -ne $normalizedBoot) {
        throw 'The complete RC2 installer failed the exact recovery-normalized C2 boot guard check.'
    }
} elseif ($Release -eq 'RC3') {
    $rc2Archive = '0a5f26a7b73d939eece38db06a9f657de02d197bac2548bb691b2c1adb589703'
    $rc2Helper = 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c'
    if ($ExpectedArchiveSha256 -ne '64172efc95c30be7ac6ebb594320e5342782b85f97c598593067e122e3b3f0a8' -or
        $certified.payload_partitions -ne 18 -or $receipt.signer.certificate_sha256 -ne $owner -or
        $receipt.preflight_boot_guard.guard_revision -ne 2 -or
        $receipt.preflight_boot_guard.expected_full_boot_sha256 -ne $normalizedBoot -or
        $certified.rc2_source_archive_sha256 -ne $rc2Archive -or $receipt.rc2_source_archive_sha256 -ne $rc2Archive -or
        $certified.rc2_preflight_helper_sha256 -ne $rc2Helper -or $receipt.rc2_preflight_helper_sha256 -ne $rc2Helper -or
        $certified.rc3_boot_delivery.sha256 -ne $lane.Boot -or $receipt.rc3_boot_delivery.sha256 -ne $lane.Boot -or
        !$certified.rc3_boot_delivery.kernel_forces_selinux_enforcing -or
        !$receipt.rc3_boot_delivery.kernel_forces_selinux_enforcing) {
        throw 'The complete RC3 installer failed the pinned archive, inherited preflight or enforcing BOOT checks.'
    }
} elseif ($Release -eq 'RC4') {
    $rc3Archive = '64172efc95c30be7ac6ebb594320e5342782b85f97c598593067e122e3b3f0a8'
    $rc3Helper = 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c'
    $certifiedBoot = $certified.rc4_boot_delivery.boot
    $receiptBoot = $receipt.rc4_boot_delivery.boot
    if ($package.Name -ne 'SM-G998B-ColorOS-17.0.1.203-RC4-owner-signed.zip' -or
        $ExpectedArchiveSha256 -ne '5f127a5c98c7c41cc5829a562e07c38ec46c34ad6024cbf567ffb22bcd274466' -or
        $certified.payload_partitions -ne 18 -or $receipt.signer.certificate_sha256 -ne $owner -or
        $receipt.preflight_boot_guard.guard_revision -ne 2 -or
        $receipt.preflight_boot_guard.expected_full_boot_sha256 -ne $normalizedBoot -or
        $certified.source_rc3_archive_sha256 -ne $rc3Archive -or $receipt.source_rc3_archive_sha256 -ne $rc3Archive -or
        $certified.unchanged_preflight_helper_sha256 -ne $rc3Helper -or
        $receipt.unchanged_preflight_helper_sha256 -ne $rc3Helper -or
        $certifiedBoot.sha256 -ne $lane.Boot -or $receiptBoot.sha256 -ne $lane.Boot -or
        !$certifiedBoot.kernel_forces_selinux_enforcing -or !$receiptBoot.kernel_forces_selinux_enforcing -or
        $certifiedBoot.ksu_susfs_enabled -isnot [bool] -or $certifiedBoot.ksu_susfs_enabled -or
        $receiptBoot.ksu_susfs_enabled -isnot [bool] -or $receiptBoot.ksu_susfs_enabled) {
        throw 'The complete RC4 installer failed the pinned archive, inherited preflight or enforcing BOOT checks.'
    }
} elseif ($Release -eq 'RC5') {
    $rc4Archive = '5f127a5c98c7c41cc5829a562e07c38ec46c34ad6024cbf567ffb22bcd274466'
    $rc4Helper = 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c'
    $certifiedBoot = $certified.rc5_boot_delivery.boot
    $receiptBoot = $receipt.rc5_boot_delivery.boot
    if ($package.Name -ne 'SM-G998B-ColorOS-17.0.1.203-RC5-owner-signed.zip' -or
        $ExpectedArchiveSha256 -ne 'f62253289bf410f8d37a024c1bc9e900b454af77b6dfb0e8aa8950fecc4356fc' -or
        $certified.payload_partitions -ne 18 -or $receipt.signer.certificate_sha256 -ne $owner -or
        !$receipt.liblp_exact_layout_readback -or
        $receipt.preflight_boot_guard.guard_revision -ne 2 -or
        $receipt.preflight_boot_guard.expected_full_boot_sha256 -ne $normalizedBoot -or
        $certified.source_rc4_archive_sha256 -ne $rc4Archive -or $receipt.source_rc4_archive_sha256 -ne $rc4Archive -or
        $certified.unchanged_preflight_helper_sha256 -ne $rc4Helper -or $receipt.unchanged_preflight_helper_sha256 -ne $rc4Helper -or
        $certifiedBoot.sha256 -ne $lane.Boot -or $receiptBoot.sha256 -ne $lane.Boot -or
        !$certifiedBoot.kernel_forces_selinux_enforcing -or !$receiptBoot.kernel_forces_selinux_enforcing -or
        $certifiedBoot.ksu_susfs_enabled -isnot [bool] -or $certifiedBoot.ksu_susfs_enabled -or
        $receiptBoot.ksu_susfs_enabled -isnot [bool] -or $receiptBoot.ksu_susfs_enabled) {
        throw 'The complete RC5 installer failed the exact archive, inherited preflight or enforcing BOOT checks.'
    }
} elseif ($Release -eq 'RC6') {
    $rc5Archive = 'f62253289bf410f8d37a024c1bc9e900b454af77b6dfb0e8aa8950fecc4356fc'
    $rc5Helper = 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c'
    $policy = 'b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95'
    if ($package.Name -ne 'SM-G998B-ColorOS-17.0.1.203-RC6-owner-signed.zip' -or
        $ExpectedArchiveSha256 -ne '25c9d24143e4e1f769893925c4058a7adb8659f86bdfd0cfe0af9660e3146bbc' -or
        $certified.payload_partitions -ne 18 -or $receipt.signer.certificate_sha256 -ne $owner -or
        !$receipt.liblp_exact_layout_readback -or
        $receipt.preflight_boot_guard.guard_revision -ne 2 -or
        $receipt.preflight_boot_guard.expected_full_boot_sha256 -ne $normalizedBoot) {
        throw 'The complete RC6 installer failed the exact archive or stock preflight checks.'
    }
    foreach ($evidence in $certified, $receipt) {
        $boot = $evidence.rc6_boot_delivery.boot
        if ($evidence.source_rc5_archive_sha256 -ne $rc5Archive -or
            $evidence.unchanged_preflight_helper_sha256 -ne $rc5Helper -or
            $evidence.rc6_policy_sha256 -ne $policy -or
            $evidence.embedded_policy_file_sha256_verified_from_images.odm.'/etc/selinux/precompiled_sepolicy' -ne $policy -or
            $evidence.property_area_initialized_in_enforcing_host_test -ne $true -or
            $evidence.partition_deliveries.vendor.image_sha256 -ne $receipt.partitions.vendor.sha256 -or
            $evidence.partition_deliveries.odm.image_sha256 -ne $receipt.partitions.odm.sha256 -or
            $boot.sha256 -ne $lane.Boot -or !$boot.kernel_forces_selinux_enforcing -or
            $boot.ksu_susfs_enabled -isnot [bool] -or $boot.ksu_susfs_enabled) {
            throw 'The complete RC6 installer failed the RC5 derivation, enforcing BOOT or V5 policy checks.'
        }
    }
} elseif ($Release -eq 'RC7') {
    $rc6Archive = '25c9d24143e4e1f769893925c4058a7adb8659f86bdfd0cfe0af9660e3146bbc'
    $guard = 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c'
    $policy = 'b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95'
    $init = 'bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee'
    $defaultProp = 'ec9f1266683cff61ce8315b05cc3e29ba3e962c907c8dd43d664aab95bb67eb4'
    if ($package.Name -ne 'SM-G998B-ColorOS-17.0.1.203-RC7-owner-signed.zip' -or
        $certified.payload_partitions -ne 18 -or $receipt.signer.certificate_sha256 -ne $owner -or
        !$receipt.liblp_exact_layout_readback -or $receipt.preflight_boot_guard.guard_revision -ne 2 -or
        $receipt.preflight_boot_guard.expected_full_boot_sha256 -ne $normalizedBoot -or
        $certified.preflight_sha256 -notmatch '^[a-f0-9]{64}$' -or
        $certified.rc7_policy_sha256 -ne $policy -or $receipt.rc7_policy_sha256 -ne $policy) {
        throw 'The complete RC7 archive failed the stock guard, policy, or signed preflight proof checks.'
    }
    foreach ($evidence in $certified, $receipt) {
        $boot = $evidence.rc7_boot_delivery.boot
        if ($evidence.source_rc6_archive_sha256 -ne $rc6Archive -or
            $evidence.unchanged_preflight_helper_sha256 -ne $guard -or
            $evidence.rc7_init_parser_sha256 -ne $init -or $evidence.rc7_vendor_zygote -ne 'zygote64' -or
            $evidence.rc7_vendor_default_prop_sha256 -ne $defaultProp -or
            $evidence.partition_deliveries.system.image_sha256 -ne $receipt.partitions.system.sha256 -or
            $evidence.partition_deliveries.vendor.image_sha256 -ne $receipt.partitions.vendor.sha256 -or
            $evidence.embedded_policy_file_sha256_verified_from_images.odm.'/etc/selinux/precompiled_sepolicy' -ne $policy -or
            $evidence.property_area_initialized_in_enforcing_host_test -ne $true -or
            $boot.sha256 -ne $lane.Boot -or $boot.init_fatal_reboot_target -ne 'recovery' -or
            !$boot.kernel_forces_selinux_enforcing -or $boot.ksu_susfs_enabled -isnot [bool] -or $boot.ksu_susfs_enabled -or
            !$boot.avb.authenticated_signature_verified -or !$boot.avb.footer.signed_raw_hash_verified) {
            throw 'The complete RC7 archive failed the RC6 derivation, enforcing BOOT, or active policy checks.'
        }
    }
}
if ((Get-FileHash -LiteralPath $package.FullName -Algorithm SHA256).Hash -ne $ExpectedArchiveSha256) {
    throw "The $Release archive SHA-256 differs from the independently verified owner archive."
}
if ($VerifyOnly) {
    "$Release archive SHA-256, installer revision and owner signature receipt verified."
    return
}

$live = (@(& $adb -d shell -T -n 'cat /tmp/recovery.log') -join "`n")
if ($LASTEXITCODE -ne 0) { throw 'Could not read the recovery preflight log.' }
if ($Recovery -eq 'TWRP') {
    $install = $live.LastIndexOf("Installing zip file '/tmp/p3s-rc3-twrp-owner-signed-preflight.zip'", [StringComparison]::OrdinalIgnoreCase)
} elseif ($ManualSideload) {
    $releaseTag = $Release.ToLowerInvariant()
    $install = $live.LastIndexOf("Installing zip file '/tmp/p3s-$releaseTag-owner-signed-preflight.zip'", [StringComparison]::OrdinalIgnoreCase)
} else {
    $command = $live.LastIndexOf("I:Command 'sideload' received")
    if ($command -lt 0) { throw 'No sideload command is recorded.' }
    $install = $live.IndexOf("Installing ZIP file '/sideload/package.zip'", $command, [StringComparison]::OrdinalIgnoreCase)
}
if ($install -lt 0) { throw 'No signed installer preflight is recorded.' }
$check = $live.Substring($install)
if ($check -notmatch '(?i)ZIP signature verified successfully' -or
    $check -notmatch ([regex]::Escape($lane.Marker) + '\s*script succeeded: result')) {
    throw "OrangeFox did not pass the exact signed $Release preflight."
}

$log = Join-Path $work $lane.Log
if (Test-Path -LiteralPath $log) {
    $stem = [IO.Path]::GetFileNameWithoutExtension($lane.Log)
    $log = Join-Path $work ('{0}-{1:yyyyMMdd-HHmmss}.log' -f $stem, [DateTime]::UtcNow)
}
"Transfer log: $(Split-Path -Leaf $log)"
if ($Recovery -eq 'TWRP' -or $ManualSideload) {
    $prepare = if ($Recovery -eq 'TWRP') { 'Enter-P3sTwrpSideload.ps1' } else { 'Enter-P3sSideload.ps1' }
    & (Join-Path $PSScriptRoot $prepare) -Project $project -PrepareOnly
    "Ready for $Recovery UI sideload"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do {
        $state = & $adb -d get-state 2>$null
        if ($LASTEXITCODE -eq 0 -and $state -eq 'sideload') { break }
        Start-Sleep -Milliseconds 650
    } while ($timer.Elapsed.TotalSeconds -lt 180)
    if ($state -ne 'sideload') { throw "$Recovery did not enter the requested UI sideload." }
} else {
    & (Join-Path $PSScriptRoot 'Enter-P3sSideload.ps1') -Project $project
}
& $adb -d sideload $package.FullName 2>&1 | ForEach-Object {
    $line = [string]$_
    Add-Content -LiteralPath $log -Value $line -Encoding utf8
    if ($line -match '\(~([0-9]0|100)%\)' -or $line -match '(?i)Total xfer|error|failed') { $line }
}
$code = $LASTEXITCODE
Add-Content -LiteralPath $log -Value "ADB sideload exit code $code" -Encoding utf8
if ($code -ne 0) { throw "$Release sideload exited $code. See $log." }
"$Release transfer finished. Check the installer result and partition readbacks before rebooting."
