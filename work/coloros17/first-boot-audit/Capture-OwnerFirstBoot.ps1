[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $OutputFile,
    [string] $AdbPath = "$PSScriptRoot/../tools/platform-tools/adb.exe",
    [ValidateRange(1, 65535)] [int] $Port = 5037,
    [ValidateSet('RC2', 'RC3', 'RC4', 'RC5', 'RC6', 'RC7')] [string] $Release = 'RC2'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$adb = (Get-Item -LiteralPath $AdbPath).FullName
$project = Split-Path -Parent $PSScriptRoot
$factoryApex = '/system/apex/com.android.runtime.apex'
$vndkApex = '/system_ext/apex/com.android.vndk.v30.apex'
$runtimeReceipt = Get-Content -Raw -LiteralPath "$project/runtime-fix/owner-apex/signed-readback.json" | ConvertFrom-Json
$selection = Get-Content -Raw -LiteralPath "$project/runtime-fix/owner-system/installed-policy-selection.json" | ConvertFrom-Json
$Release = $Release.ToUpperInvariant()
$releaseTag = $Release.ToLowerInvariant()
$policyRevision = 'V4'
$expectedPolicySha256 = $selection.selected_policy_sha256
if ($Release -in 'RC6','RC7') {
    $policyProof = Get-Content -Raw -LiteralPath "$project/rc6-policy/v5-final/property-policy-proof.json" | ConvertFrom-Json
    if ($policyProof.policy_sha256 -ne 'b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95') {
        throw "The $Release policy proof does not identify the exact V5 precompiled policy."
    }
    $policyRevision = 'V5'
    $expectedPolicySha256 = $policyProof.policy_sha256
}
$installedPolicyKey = "installed${policyRevision}Sha256"
$expectedPolicyKey = "expected${policyRevision}Sha256"
$policyMatchKey = "installed${policyRevision}PolicyMatches"
if ($Release -in 'RC5','RC6','RC7') {
    $proof = Get-Content -Raw -LiteralPath "$project/release-signing/rc5-boot-delivery/boot-verification.json" | ConvertFrom-Json
    if ($proof.model -ne 'SM-G998B' -or $proof.bootloader -ne 'G998BXXSJHZC2' -or
        $proof.candidate_boot_sha256 -ne 'f22db89f8f3ef694cbd164a4eb88a459b7f23a485625a402925a1b8a01cf5354' -or
        $proof.candidate_boot_bytes -ne 67108864 -or !$proof.avb_payload_verified -or !$proof.strict_enforcing_kernel) {
        throw "The $Release delivery proof does not identify the verified enforcing BOOT image."
    }
    $bootSha256 = $proof.candidate_boot_sha256
    if ($Release -eq 'RC7') {
        $rc7Boot = Get-Content -Raw -LiteralPath "$project/rc7-boot/fatal-recovery/boot-verification.json" | ConvertFrom-Json
        $rc7Init = Get-Content -Raw -LiteralPath "$project/rc7-boot/fatal-target-parser/init-parser-proof.json" | ConvertFrom-Json
        if ($rc7Boot.model -ne $proof.model -or $rc7Boot.bootloader -ne $proof.bootloader -or
            $rc7Boot.source_rc6_boot_sha256 -ne $bootSha256 -or
            $rc7Boot.candidate_boot_sha256 -ne 'df3215116c4f9977e2ef7f1bfddb847b099d61c7ba7d7988ca74bb1c2eca01cd' -or
            $rc7Boot.candidate_boot_bytes -ne 67108864 -or !$rc7Boot.kernel_forces_selinux_enforcing -or
            !$rc7Boot.aosp_avb_signature_and_hash_verified -or $rc7Boot.intended_fatal_init_reboot_target -ne 'recovery') {
            throw 'The RC7 delivery proof does not identify the exact recovery-target BOOT image.'
        }
        if ($rc7Init.path_inside_system -ne '/system/bin/init' -or
            $rc7Init.patched_sha256 -ne 'bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee' -or
            !$rc7Init.unchanged_bytes_except_single_instruction) {
            throw 'The RC7 init proof does not identify the exact fatal-reboot parser fix.'
        }
        $bootSha256 = $rc7Boot.candidate_boot_sha256
    }
    $delivery = @{
        avb_top_flags = 2
        physical_images = @{ boot = @{ sha256 = $bootSha256 } }
        ramdisk = @{ model = $proof.model; bootloader = $proof.bootloader; new_fstab_sha256 = $proof.direct_first_stage_fstab_sha256 }
    }
} else {
    $delivery = Get-Content -Raw -LiteralPath "$project/release-signing/$releaseTag-boot-delivery/boot-delivery-readback.json" | ConvertFrom-Json
}
$mountTag = if ($Release -in 'RC4','RC5','RC6','RC7') { 'rc3' } else { $releaseTag }
$mountFixture = Get-Content -Raw -LiteralPath "$PSScriptRoot/$mountTag-official-unpack/early-mount-readback.json" | ConvertFrom-Json
if ($mountFixture.fstab_sha256 -cne $delivery.ramdisk.new_fstab_sha256) {
    throw "The mount fixture does not match the released $Release fstab."
}
$expectedMounts = $mountFixture.normal_boot_merged_logical_mounts
$releaseNumber = $Release[-1]
$expectedBootKey = "expectedRc${releaseNumber}Sha256"
$exactBootCheck = "exactRc${releaseNumber}BootPartition"
$diagnostics = [ordered] @{}

function Read-Adb([string[]] $Command) {
    $ErrorActionPreference = 'Continue'
    $results = @(& $adb -P $Port -d @Command 2>&1)
    $code = $LASTEXITCODE
    if ($code -eq 0) {
        $stdout = (($results | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n").Trim()
        $diagnostics[$Command -join ' '] = if ($stdout) { 'read' } else { 'empty' }
        if ($stdout) { $stdout }
        return
    }
    $diagnostics[$Command -join ' '] = switch -Regex ($results -join "`n") {
        'device unauthorized' { 'unauthorized'; break }
        'device offline' { 'offline'; break }
        'more than one device' { 'multiple_usb_devices'; break }
        'permission denied|operation not permitted' { 'permission_denied'; break }
        'cannot find device|device .* not found|no devices|no device' { 'no_usb_device'; break }
        'service.*not found|can.t find service' { 'service_unavailable'; break }
        default { 'unavailable' }
    }
}

function Read-DeviceHash([string] $Path) {
    $value = Read-Adb @('shell', 'sha256sum', $Path)
    if ($value -match '^([0-9a-f]{64})\s') { return $Matches[1].ToLowerInvariant() }
    if ($value) { $diagnostics["shell sha256sum $Path"] = 'unexpected_digest_output' }
}

function Test-Value($Actual, $Expected) {
    if ([string]::IsNullOrWhiteSpace($Actual)) { return $null }
    $Actual -ceq $Expected
}

function Test-Checks([object[]] $Checks) {
    if ($Checks.Where({ $_ -is [bool] -and -not $_ }).Count) { return $false }
    if ($Checks.Where({ $null -eq $_ }).Count) { return $null }
    $true
}

$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
if (Test-Path -LiteralPath $destination) { throw 'Choose a new evidence file for each capture.' }
$state = Read-Adb @('get-state')
if (-not $state) { $state = $diagnostics['get-state'] }
elseif ($state -notin 'device','offline','unauthorized','recovery','sideload','bootloader','rescue') { $state = 'unrecognized' }
$report = [ordered] @{
    capturedAtUtc = [DateTime]::UtcNow.ToString('o')
    expectedRelease = "SM-G998B ColorOS 17.0.1.203 $Release"
    expectedVerifiedBootFlags = $delivery.avb_top_flags
    adbState = $state
    status = "adb_$state"
    probeStatus = $diagnostics
}

if ($state -eq 'device') {
    $wanted = @(
        'ro.product.vendor.model', 'ro.product.vendor.device', 'ro.boot.em.model', 'ro.boot.bootloader', 'ro.bootloader',
        'ro.boot.verifiedbootstate', 'ro.boot.veritymode', 'ro.boot.vbmeta.device_state', 'ro.boot.vbmeta.digest',
        'ro.build.version.release', 'ro.build.version.sdk', 'ro.build.version.incremental',
        'ro.oplus.image.system.version', 'ro.product.first_api_level', 'ro.vndk.version',
        'sys.boot_completed', 'sys.user.0.ce_available', 'init.svc.zygote', 'init.svc.vold',
        'init.svc.keystore2', 'init.svc.vendor.keymaster-4-0', 'init.svc.surfaceflinger',
        'vendor.tzdaemon', 'vendor.tzts_daemon', 'apexd.status'
    )
    if ($Release -eq 'RC7') { $wanted += 'ro.boot.init_fatal_reboot_target', 'ro.zygote' }
    $props = [ordered] @{}
    foreach ($line in ((Read-Adb @('shell', 'getprop')) -split '\r?\n')) {
        if ($line -match '^\[([^]]+)\]: \[(.*)\]\s*$' -and $Matches[1] -in $wanted) {
            $props[$Matches[1]] = $Matches[2]
        }
    }
    $report.properties = $props
    $report.kernel = Read-Adb @('shell', 'uname', '-r')
    $report.bootId = Read-Adb @('shell', 'cat', '/proc/sys/kernel/random/boot_id')
    $report.bootUptime = Read-Adb @('shell', 'cat', '/proc/uptime')
    $report.selinux = Read-Adb @('shell', 'getenforce')
    $report.selinuxKernelFlag = Read-Adb @('shell', 'cat', '/sys/fs/selinux/enforce')
    $report.user0State = Read-Adb @('shell', 'timeout', '5', 'am', 'get-started-user-state', '0')
    $mountTable = Read-Adb @('shell', 'cat', '/proc/mounts')
    $report.mounts = @($mountTable -split '\r?\n' |
        Where-Object { $_ -match '^\S+\s+(?:/|/data|/metadata|/keyrefuge|/system|/system_ext|/product|/vendor|/odm|/my_[\w]+)\s+' })
    $report.policy = [ordered] @{
        $installedPolicyKey = Read-DeviceHash '/odm/etc/selinux/precompiled_sepolicy'
        $expectedPolicyKey = $expectedPolicySha256
        stamps = [ordered] @{}
    }
    foreach ($partition in @('plat', 'system_ext', 'product')) {
        $stamp = $selection.stamps.$partition
        $source = $stamp.source_stamp_path
        if ($partition -ne 'plat') { $source = "/$partition$source" }
        $report.policy.stamps[$partition] = [ordered] @{
            expected = $stamp.stamp_value
            source = Read-Adb @('shell', 'cat', $source)
            odm = Read-Adb @('shell', 'cat', "/odm$($stamp.odm_stamp_path)")
        }
    }

    $report.runtimeApex = [ordered] @{
        expectedSha256 = $runtimeReceipt.container_sha256
        factorySha256 = Read-DeviceHash $factoryApex
        modules = @()
        infoStatus = 'unavailable'
    }
    $apexInfo = Read-Adb @('shell', 'cat', '/apex/apex-info-list.xml')
    if ($apexInfo) {
        try {
            $xml = [xml] $apexInfo
            if ($xml.DocumentElement.Name -cne 'apex-info-list') { throw [System.Xml.XmlException]::new('Unexpected APEX document root') }
            $report.runtimeApex.modules = @($xml.SelectNodes('/apex-info-list/apex-info') |
                Where-Object { $_.moduleName -in @('com.android.runtime', 'com.android.vndk.v30') } |
                ForEach-Object {
                    [ordered] @{
                        name = $_.moduleName
                        path = $_.modulePath
                        factory = $_.isFactory -eq 'true'
                        active = $_.isActive -eq 'true'
                        version = $_.versionCode
                    }
                })
            $report.runtimeApex.infoStatus = 'read'
        } catch [System.Management.Automation.PSInvalidCastException], [System.Xml.XmlException] {
            $report.runtimeApex.infoStatus = 'malformed_or_incomplete'
        }
    }
    $runtime = @($report.runtimeApex.modules | Where-Object { $_.name -eq 'com.android.runtime' -and $_.active })
    $vndk = @($report.runtimeApex.modules | Where-Object { $_.name -eq 'com.android.vndk.v30' -and $_.active })
    $policyChecks = @((Test-Value $report.policy[$installedPolicyKey] $report.policy[$expectedPolicyKey]))
    foreach ($stamp in $report.policy.stamps.Values) {
        $policyChecks += @((Test-Value $stamp.source $stamp.expected), (Test-Value $stamp.odm $stamp.expected))
    }
    $observedMounts = @{}
    foreach ($line in $report.mounts) {
        $device, $path, $type = ($line -split '\s+')[0..2]
        $observedMounts[$path] = $type
        if ($path -eq '/' -and $type -eq 'erofs' -and $device -like '/dev/block/*' -and '/system' -notin $observedMounts.Keys) {
            $observedMounts['/system'] = $type
        }
    }
    $report.logicalMounts = [ordered] @{}
    foreach ($partition in $expectedMounts.PSObject.Properties) {
        $actual = $observedMounts["/$($partition.Name)"]
        $report.logicalMounts[$partition.Name] = [ordered] @{
            filesystem = $actual
            expectedFilesystem = $partition.Value
            matches = if ($mountTable) { $actual -ceq $partition.Value } else { $null }
        }
    }
    $bootloader = $props['ro.boot.bootloader']
    if (-not $bootloader) { $bootloader = $props['ro.bootloader'] }
    $hardware = Test-Checks @((Test-Value $bootloader $delivery.ramdisk.bootloader),
        (Test-Value $props['ro.product.vendor.model'] $delivery.ramdisk.model), (Test-Value $props['ro.product.vendor.device'] 'p3s'))
    $build = Test-Checks @((Test-Value $props['ro.build.version.release'] '17'), (Test-Value $props['ro.build.version.sdk'] '37'),
        (Test-Value $props['ro.build.version.incremental'] '1793698584457'), (Test-Value $props['ro.oplus.image.system.version'] '.08edd543'))
    $report.physicalBoot = [ordered] @{
        $expectedBootKey = $delivery.physical_images.boot.sha256
        observedSha256 = if ($hardware -eq $true) { Read-DeviceHash '/dev/block/by-name/boot' }
    }
    $selinuxEnforcing = Test-Value $report.selinux 'Enforcing'
    if ($report.selinuxKernelFlag) {
        $selinuxKernelEnforcing = Test-Value $report.selinuxKernelFlag '1'
        $selinuxEnforcing = if ($null -eq $selinuxEnforcing) { $selinuxKernelEnforcing } else { $selinuxEnforcing -and $selinuxKernelEnforcing }
    }
    $activeFactoryRuntime = if ($report.runtimeApex.infoStatus -eq 'read') {
        $runtime.Count -eq 1 -and $runtime[0].factory -and $runtime[0].path -ceq $factoryApex
    }
    $report.checks = [ordered] @{
        exactHardware = $hardware
        exactDonorBuild = $build
        exactBuildAndDevice = Test-Checks @($hardware, $build)
        $exactBootCheck = Test-Value $report.physicalBoot.observedSha256 $report.physicalBoot[$expectedBootKey]
        androidBootCompleted = Test-Value $props['sys.boot_completed'] '1'
        selinuxEnforcing = $selinuxEnforcing
        ownerUnlockedBootState = Test-Value $props['ro.boot.verifiedbootstate'] 'orange'
        $policyMatchKey = Test-Checks $policyChecks
        ownerRuntimeFactoryActive = Test-Checks @($activeFactoryRuntime,
            (Test-Value $report.runtimeApex.factorySha256 $report.runtimeApex.expectedSha256))
        vndk30FactoryActive = if ($report.runtimeApex.infoStatus -eq 'read') { $vndk.Count -eq 1 -and $vndk[0].factory -and $vndk[0].path -ceq $vndkApex }
        all13LogicalMountsMatch = Test-Checks @($report.logicalMounts.Values | ForEach-Object { $_.matches })
        dataAndMetadataMounted = if ($mountTable) { $observedMounts['/data'] -eq 'f2fs' -and $observedMounts['/metadata'] -eq 'ext4' }
        user0Unlocked = Test-Value $report.user0State 'RUNNING_UNLOCKED'
    }
    if ($Release -eq 'RC7') {
        $report.checks.fatalInitRecoveryTarget = Test-Value $props['ro.boot.init_fatal_reboot_target'] 'recovery'
        $report.rc7Artifacts = [ordered] @{
            init = [ordered] @{
                expectedSha256 = $rc7Init.patched_sha256
                installedSha256 = Read-DeviceHash '/system/bin/init'
            }
            vendorDefaultProp = [ordered] @{
                expectedSha256 = 'ec9f1266683cff61ce8315b05cc3e29ba3e962c907c8dd43d664aab95bb67eb4'
                installedSha256 = Read-DeviceHash '/vendor/default.prop'
            }
        }
        $report.checks.exactRc7InitParser = Test-Value $report.rc7Artifacts.init.installedSha256 $report.rc7Artifacts.init.expectedSha256
        $report.checks.exactRc7VendorDefaultProp = Test-Value $report.rc7Artifacts.vendorDefaultProp.installedSha256 $report.rc7Artifacts.vendorDefaultProp.expectedSha256
        $report.checks.rc7ZygoteDefault = Test-Value $props['ro.zygote'] 'zygote64'
        $report.checks.rc7SystemVendorMatch = Test-Checks @($report.checks.exactRc7InitParser,
            $report.checks.exactRc7VendorDefaultProp, $report.checks.rc7ZygoteDefault)
    }
    $report.bootIdAtEnd = Read-Adb @('shell', 'cat', '/proc/sys/kernel/random/boot_id')
    $report.checks.sameBootSession = if ($report.bootId -and $report.bootIdAtEnd) { $report.bootId -ceq $report.bootIdAtEnd }
    $report.status = if ($report.checks.sameBootSession -eq $false) { 'boot_session_changed_during_capture' }
        elseif ($report.checks.exactBuildAndDevice -eq $false -or $report.checks[$exactBootCheck] -eq $false) { 'identity_mismatch' }
        elseif ($null -eq $report.checks.exactBuildAndDevice) { 'identity_unavailable' }
        elseif ($report.checks.androidBootCompleted -ne $true) { 'android_boot_incomplete_or_unobserved' }
        elseif ($report.checks.selinuxEnforcing -eq $false) { 'selinux_enforcement_mismatch' }
        elseif ($null -eq $report.checks.selinuxEnforcing) { 'selinux_enforcement_unobserved' }
        elseif ($Release -in 'RC6','RC7' -and $report.checks[$policyMatchKey] -eq $false) { 'policy_artifact_mismatch' }
        elseif ($Release -eq 'RC7' -and $report.checks.fatalInitRecoveryTarget -eq $false) { 'boot_diagnostic_mismatch' }
        elseif ($Release -eq 'RC7' -and $report.checks.rc7SystemVendorMatch -eq $false) { 'rc7_system_vendor_mismatch' }
        elseif ($report.checks[$exactBootCheck] -eq $true -and
            ($Release -notin 'RC6','RC7' -or $report.checks[$policyMatchKey] -eq $true) -and
            ($Release -ne 'RC7' -or ($report.checks.fatalInitRecoveryTarget -eq $true -and
                $report.checks.rc7SystemVendorMatch -eq $true))) { "exact_${releaseTag}_android_booted_enforcing" }
        else { 'expected_android_build_booted_enforcing' }
}

$stream = [IO.File]::Open($destination, 'CreateNew')
try {
    $writer = [IO.StreamWriter]::new($stream)
    try { $writer.WriteLine(($report | ConvertTo-Json -Depth 8)) } finally { $writer.Dispose() }
} finally { $stream.Dispose() }
Write-Output $destination
