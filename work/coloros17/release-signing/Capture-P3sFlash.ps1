param(
    [Parameter(Mandatory)][string]$Project,
    [Parameter(Mandatory)][string]$ArchiveReceipt,
    [Parameter(Mandatory)][string]$OutputFile,
    [switch]$ManualSideload,
    [switch]$InternalMedia
)
$ErrorActionPreference = 'Stop'
$adb = Join-Path $Project 'tools/platform-tools/adb.exe'
$bootstrap = Get-Content -Raw -LiteralPath (Join-Path $Project 'release-signing/owner-recovery-bootstrap/bootstrap-receipt.json') |
    ConvertFrom-Json
$release = Get-Content -Raw -LiteralPath $ArchiveReceipt | ConvertFrom-Json
$expectedRecovery = $bootstrap.recovery_sha256
$useTwrp = $release.recovery_flavor -eq 'twrp'
if ($InternalMedia -and ($ManualSideload -or $useTwrp -or $release.installer_revision -lt 7)) {
    throw 'Internal-media capture requires a compatible owner OrangeFox release.'
}
if ($useTwrp) {
    $twrpHash = '58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01'
    if ($release.scope -ne 'owner-unlocked-legacy-c2-rc3' -or $release.installer_revision -ne 4 -or
        $release.vbmeta_flags -ne 2 -or $release.twrp_version -ne '3.7.1_12-Chiclet_v2' -or
        $release.source_rc3_archive_sha256 -ne '64172efc95c30be7ac6ebb594320e5342782b85f97c598593067e122e3b3f0a8' -or
        $release.expected_before_writes.recovery -ne $twrpHash -or
        $release.expected_before_writes.vbmeta -ne 'fc13fc14b15adfcf5f495eb2764f679784e41a57add49dfe1dde79798059d221' -or
        $release.expected_before_writes.boot -ne '28818995d6c3060df19602a0104c2c7dac9861f31f2620f9dab8466e6cdf51a1') {
        throw 'The TWRP receipt does not identify the exact clean-C2 RC3 bootstrap'
    }
    $expectedRecovery = $twrpHash
}
$marker = switch ($release.installer_revision) {
    2 {
        if ($release.scope -ne 'owner-unlocked-recovery-candidate' -or $release.vbmeta_flags -ne 0) {
            throw 'Unexpected owner-signed revision 2 release scope'
        }
        'P3S_OWNER_ROM_DEVICE_PREFLIGHT_CLEAR'
    }
    3 {
        if ($release.scope -ne 'owner-unlocked-legacy-c2-rc2' -or $release.vbmeta_flags -ne 2) {
            throw 'Unexpected C2 RC2 release scope'
        }
        'P3S_OWNER_ROM_RC2_PREFLIGHT_CLEAR'
    }
    4 {
        if ($release.scope -ne 'owner-unlocked-legacy-c2-rc3' -or $release.vbmeta_flags -ne 2) {
            throw 'Unexpected C2 RC3 release scope'
        }
        if ($useTwrp) { 'P3S_OWNER_ROM_RC3_TWRP_PREFLIGHT_CLEAR' }
        else { 'P3S_OWNER_ROM_RC3_PREFLIGHT_CLEAR' }
    }
    5 {
        if ($release.scope -ne 'owner-unlocked-legacy-c2-rc4' -or $release.vbmeta_flags -ne 2 -or
            $release.source_rc3_archive_sha256 -ne '64172efc95c30be7ac6ebb594320e5342782b85f97c598593067e122e3b3f0a8' -or
            $release.unchanged_preflight_helper_sha256 -ne 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c' -or
            $release.partitions.boot.sha256 -ne $release.rc4_boot_delivery.boot.sha256 -or
            !$release.rc4_boot_delivery.boot.kernel_forces_selinux_enforcing) {
            throw 'Unexpected C2 RC4 release scope or BOOT evidence'
        }
        'P3S_OWNER_ROM_RC4_PREFLIGHT_CLEAR'
    }
    6 {
        $boot = 'f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354'
        if ($release.scope -ne 'owner-unlocked-legacy-c2-rc5' -or $release.vbmeta_flags -ne 2 -or
            $release.source_rc4_archive_sha256 -ne '5f127a5c98c7c41cc5829a562e07c38ec46c34ad6024cbf567ffb22bcd274466' -or
            $release.unchanged_preflight_helper_sha256 -ne 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c' -or
            $release.preflight_boot_guard.guard_revision -ne 2 -or
            $release.preflight_boot_guard.expected_full_boot_sha256 -ne '9d405a0c06e14403bff0a260d51833121877e0812d105eaac99278ebdbc05642' -or
            $release.partitions.boot.sha256 -ne $boot -or $release.rc5_boot_delivery.boot.sha256 -ne $boot -or
            !$release.rc5_boot_delivery.boot.kernel_forces_selinux_enforcing) {
            throw 'Unexpected C2 RC5 release scope, stock preflight or BOOT evidence'
        }
        'P3S_OWNER_ROM_RC5_PREFLIGHT_CLEAR'
    }
    7 {
        $boot = 'f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354'
        $policy = 'b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95'
        if ($release.scope -ne 'owner-unlocked-legacy-c2-rc6' -or $release.vbmeta_flags -ne 2 -or
            $release.source_rc5_archive_sha256 -ne 'f62253289bf410f8d37a024c1bc9e900b454af77b6dfb0e8aa8950fecc4356fc' -or
            $release.unchanged_preflight_helper_sha256 -ne 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c' -or
            $release.preflight_boot_guard.guard_revision -ne 2 -or
            $release.preflight_boot_guard.expected_full_boot_sha256 -ne '9d405a0c06e14403bff0a260d51833121877e0812d105eaac99278ebdbc05642' -or
            $release.partitions.boot.sha256 -ne $boot -or $release.rc6_boot_delivery.boot.sha256 -ne $boot -or
            !$release.rc6_boot_delivery.boot.kernel_forces_selinux_enforcing -or $release.rc6_policy_sha256 -ne $policy -or
            $release.embedded_policy_file_sha256_verified_from_images.odm.'/etc/selinux/precompiled_sepolicy' -ne $policy -or
            $release.property_area_initialized_in_enforcing_host_test -ne $true) {
            throw 'Unexpected C2 RC6 release scope, stock preflight, enforcing BOOT or V5 policy evidence'
        }
        'P3S_OWNER_ROM_RC6_PREFLIGHT_CLEAR'
    }
    8 {
        $boot = 'df3215116c4f9977e2ef7f1bfddb847b099d61c7ba7d7988ca74bb1c2eca01cd'
        $policy = 'b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95'
        $init = 'bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee'
        $defaultProp = 'ec9f1266683cff61ce8315b05cc3e29ba3e962c907c8dd43d664aab95bb67eb4'
        if ($release.scope -ne 'owner-unlocked-legacy-c2-rc7' -or $release.vbmeta_flags -ne 2 -or
            $release.source_rc6_archive_sha256 -ne '25c9d24143e4e1f769893925c4058a7adb8659f86bdfd0cfe0af9660e3146bbc' -or
            $release.unchanged_preflight_helper_sha256 -ne 'ef50b751cb00fcb8d00d7ceb4dc074e8166939d8f0b56933c720156f24feb94c' -or
            $release.preflight_boot_guard.guard_revision -ne 2 -or
            $release.preflight_boot_guard.expected_full_boot_sha256 -ne '9d405a0c06e14403bff0a260d51833121877e0812d105eaac99278ebdbc05642' -or
            $release.partitions.boot.sha256 -ne $boot -or $release.rc7_boot_delivery.boot.sha256 -ne $boot -or
            $release.rc7_boot_delivery.boot.init_fatal_reboot_target -ne 'recovery' -or
            !$release.rc7_boot_delivery.boot.kernel_forces_selinux_enforcing -or
            $release.rc7_policy_sha256 -ne $policy -or
            $release.rc7_init_parser_sha256 -ne $init -or $release.rc7_vendor_zygote -ne 'zygote64' -or
            $release.rc7_vendor_default_prop_sha256 -ne $defaultProp -or
            $release.partition_deliveries.system.image_sha256 -ne $release.partitions.system.sha256 -or
            $release.partition_deliveries.vendor.image_sha256 -ne $release.partitions.vendor.sha256 -or
            $release.embedded_policy_file_sha256_verified_from_images.odm.'/etc/selinux/precompiled_sepolicy' -ne $policy -or
            $release.property_area_initialized_in_enforcing_host_test -ne $true) {
            throw 'Unexpected RC7 stock guard, enforcing BOOT or active policy evidence.'
        }
        'P3S_OWNER_ROM_RC7_PREFLIGHT_CLEAR'
    }
    default { throw 'Unexpected installer revision' }
}
if ($release.model -ne 'SM-G998B' -or -not $release.recovery_installer_included -or
    -not $release.all_payloads_verified_in_zip) {
    throw 'The archive receipt does not identify a verified SM-G998B recovery installer'
}
$log = (& $adb -d shell -T -n 'cat /tmp/recovery.log') -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Could not capture the recovery log' }
$preflightMatches = [regex]::Matches($log, [regex]::Escape($marker) + '\s*script succeeded: result')
if ($preflightMatches.Count -eq 0) { throw 'The successful preflight log is missing' }
$preflight = $preflightMatches[$preflightMatches.Count - 1].Index
$command = $preflight
if (!$useTwrp -and !$ManualSideload -and !$InternalMedia) {
    $command = $log.LastIndexOf("I:Command 'sideload' received")
    if ($command -le $preflight) { throw 'The full ROM sideload command is missing after the successful smoke test' }
}
$installPath = if ($InternalMedia) {
    $releaseNumber = $release.installer_revision - 1
    "/data/media/0/Download/SM-G998B-ColorOS-17.0.1.203-RC$releaseNumber-owner-signed.zip"
} else { '/sideload/package.zip' }
$installLine = "Installing ZIP file '$installPath'"
$install = $log.IndexOf($installLine, $command, [StringComparison]::OrdinalIgnoreCase)
if ($install -lt 0) { throw 'The expected archive has no installation record after the successful smoke test' }
if ($InternalMedia) {
    $install = $log.LastIndexOf("Installing ZIP file '", [StringComparison]::OrdinalIgnoreCase)
    if ($install -lt $command -or !$log.Substring($install).StartsWith($installLine, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The latest recovery install does not identify the expected internal-media archive.'
    }
}
$run = $log.Substring($install)
$signature = $run -match '(?i)ZIP signature verified successfully'
$finished = $run -match '(?i)script succeeded: result'
if ($release.installer_revision -eq 8) {
    $finished = $run -match 'P3S_OWNER_ROM_RC7_INSTALL_COMPLETE\s*script succeeded: result'
}
$errors = @($run -split '\r?\n' | Where-Object {
    $_ -match '(?i)failed to unmount|device checks failed|zip signature verification failed|updater error|partition readback failed|Error installing zip|failed to update dynamic partitions|block_image_update failed|p3s preflight:'
} | Select-Object -Unique)

$readback = [ordered]@{}
foreach ($part in 'boot','vendor_boot','dtbo','vbmeta_system','vbmeta','recovery') {
    $path="/dev/block/by-name/$part"
    $line=& $adb -d shell -T -n "sha256sum '$path'"
    $expected=if($part -eq 'recovery') {$expectedRecovery} else {$release.partitions.$part.sha256}
    $actual=$null
    if ($LASTEXITCODE -eq 0 -and "$line" -match '^([a-f0-9]{64})\s+') { $actual=$Matches[1] }
    $readback[$part]=[ordered]@{actual=$actual; expected=$expected; match=($actual -eq $expected)}
}
$hardwareMatch = @($readback.Values | Where-Object {!$_.match}).Count -eq 0
$result=[ordered]@{
    model='SM-G998B'
    captured_at_utc=[DateTime]::UtcNow.ToString('o')
    installer_revision=$release.installer_revision
    scope=$release.scope
    vbmeta_flags=$release.vbmeta_flags
    owner_certificate_sha256=$release.signer.certificate_sha256
    signed_prefix_sha256=$release.signer.signed_prefix_sha256
    preflight_boot_guard=$release.preflight_boot_guard
    owner_signature_accepted=$signature
    installer_reported_success=$finished
    logical_readbacks_reached=($finished -and $readback.vbmeta.match -and $errors.Count -eq 0)
    boot_partition_hashes_match=$hardwareMatch
    physical_partitions=$readback
    observed_errors=$errors
    ready_to_boot=($signature -and $finished -and $hardwareMatch -and $errors.Count -eq 0)
    android_boot_verified=$false
    live_selinux_enforcing_verified=$false
}
if ($release.installer_revision -eq 7) {
    $result.rc6_policy_sha256 = $release.rc6_policy_sha256
}
if ($release.installer_revision -eq 8) {
    $result.rc7_policy_sha256 = $release.rc7_policy_sha256
    $result.rc7_fatal_init_target = $release.rc7_boot_delivery.boot.init_fatal_reboot_target
    $result.rc7_init_parser_sha256 = $release.rc7_init_parser_sha256
    $result.rc7_vendor_default_prop_sha256 = $release.rc7_vendor_default_prop_sha256
    $result.rc7_vendor_zygote = $release.rc7_vendor_zygote
}
if ($InternalMedia) { $result.install_transport = 'internal_media' }
if ($useTwrp) {
    $result.recovery_flavor = 'twrp'
    $result.preflight_boot_guard = [ordered]@{
        guard_sha256 = $release.recovery_guard_sha256
        expected_full_boot_sha256 = $release.expected_before_writes.boot
    }
    $result.expected_before_writes = $release.expected_before_writes
}
$result | ConvertTo-Json -Depth 6 | Tee-Object -FilePath $OutputFile
