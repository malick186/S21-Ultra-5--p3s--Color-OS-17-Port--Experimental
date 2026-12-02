<#
.SYNOPSIS
Stages or installs an exact owner-signed ColorOS ZIP through internal media.
.DESCRIPTION
Run with Stage while stock C2 is booted and the user's storage is unlocked.
After booting the pinned owner OrangeFox, run with Install and a new output
receipt path. Recovery must be able to read the staged file from user 0's
Download directory. The Install stage returns to recovery for boot checks.
#>
[CmdletBinding(DefaultParameterSetName = 'Stage')]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Proof,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedArchiveSha256,
    [Parameter(Mandatory)][ValidateSet('RC6','RC7')][string]$Release,
    [Parameter(Mandatory, ParameterSetName = 'Stage')][switch]$Stage,
    [Parameter(Mandatory, ParameterSetName = 'Install')][switch]$Install,
    [Parameter(Mandatory, ParameterSetName = 'Install')][string]$OutputFile
)

$ErrorActionPreference = 'Stop'
$Release = $Release.ToUpperInvariant()
$project = Split-Path $PSScriptRoot -Parent
$adb = Join-Path $project 'tools/platform-tools/adb.exe'
$owner = '98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57'
$keyring = '6bdf6882a2b50c7ce4292cbc1249b898eeba8f9b2fca7537af71270d06f6ef92'
$name = "SM-G998B-ColorOS-17.0.1.203-$Release-owner-signed.zip"
$package = Get-Item -LiteralPath $Archive
if ($package.Name -cne $name -or $package.PSIsContainer) { throw 'Unexpected ColorOS archive name.' }
if (!$Stage -and !$Install) { throw 'Select Stage or Install explicitly.' }
if ($Install) {
    $OutputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFile)
    if ((Test-Path -LiteralPath $OutputFile) -or !(Test-Path -LiteralPath (Split-Path -Parent $OutputFile) -PathType Container)) {
        throw 'Choose an unused flash receipt path in an existing directory.'
    }
}
& (Join-Path $PSScriptRoot 'Install-VerifiedRC2.ps1') -Archive $package.FullName -Proof $Proof `
    -ExpectedArchiveSha256 $ExpectedArchiveSha256 -Release $Release -VerifyOnly

function Invoke-Phone {
    $lines = @(& $adb -d @args)
    if ($LASTEXITCODE -ne 0) { throw "ADB failed during $($args[0])." }
    $lines
}

function Verify-RemoteFile([string]$Path, [long]$Length, [string]$Digest) {
    $file = @(Invoke-Phone shell -T -n "test -f '$Path' && test ! -L '$Path' && stat -c %s '$Path' && sha256sum '$Path'")
    if ($file.Count -ne 2 -or $file[0].Trim() -ne "$Length" -or $file[1] -notmatch "^$Digest\s") {
        throw 'The staged internal-media file failed the byte count or SHA-256 check.'
    }
}

if ($Stage) {
    if ((Invoke-Phone get-state) -ne 'device') { throw 'Stage the archive from booted stock Android.' }
    $identity = @(Invoke-Phone shell -T -n 'getprop ro.product.model; getprop ro.product.device; getprop ro.bootloader; getprop ro.build.version.incremental; getprop sys.boot_completed; getprop sys.user.0.ce_available; getprop ro.boot.verifiedbootstate')
    if (($identity -join '/') -ne 'SM-G998B/p3s/G998BXXSJHZC2/G998BXXSJHZC2/1/true/orange') {
        throw 'Staging requires the exact unlocked SM-G998B running stock C2 with user storage unlocked.'
    }
    $directory = '/sdcard/Download'
    $remoteZip = "$directory/$name"
    $exists = Invoke-Phone shell -T -n "if test -e '$remoteZip' || test -L '$remoteZip'; then echo existing; else echo unused; fi"
    if ($exists -eq 'existing') {
        Verify-RemoteFile $remoteZip $package.Length $ExpectedArchiveSha256
        "The exact archive is already staged at $remoteZip."
        return
    }
    if ($exists -ne 'unused') { throw 'Could not determine whether the final internal-media path is unused.' }
    $space = @(Invoke-Phone shell -T -n "test -d '$directory' && toybox df -k '$directory'")
    $columns = @($space[-1].Trim() -split '\s+')
    if ($columns.Count -lt 6 -or $columns[3] -notmatch '^\d+$') { throw 'Could not measure internal-media free space.' }
    if ([long]$columns[3] * 1024 -lt $package.Length) { throw 'Internal media does not have enough space for the archive.' }

    $prefix = "$directory/.$name.partial-"
    $temporary = Invoke-Phone shell -T -n "toybox mktemp '$($prefix)XXXXXX'"
    if ($temporary -cnotmatch ('^' + [regex]::Escape($prefix) + '[A-Za-z0-9]{6}$')) {
        throw 'Android did not return the expected temporary archive path.'
    }
    try {
        Invoke-Phone push -Z $package.FullName $temporary
        Verify-RemoteFile $temporary $package.Length $ExpectedArchiveSha256
        Invoke-Phone shell -T -n "toybox mv -n '$temporary' '$remoteZip' && test ! -e '$temporary' && test ! -L '$remoteZip'" | Out-Null
    } finally {
        # The temporary name was created by this run. Keep the published ZIP for the user.
        & $adb -d shell -T -n "rm -f '$temporary'" 2>$null | Out-Null
    }
    "Staged and hash-verified $remoteZip."
    return
}

if ((Invoke-Phone get-state) -ne 'recovery') { throw 'Boot the pinned owner OrangeFox before installing from internal media.' }
$remoteZip = "/data/media/0/Download/$name"
$recovery = @(Invoke-Phone shell -T -n 'getprop ro.boot.em.model; getprop ro.product.device; getprop ro.boot.bootloader; getprop ro.orangefox.boot; sha256sum /system/etc/security/otacerts.zip')
if ($recovery.Count -ne 5 -or ($recovery[0..3] -join '/') -ne 'SM-G998B/p3s/G998BXXSJHZC2/1' -or $recovery[4] -notmatch "^$keyring\s") {
    throw 'The recovery does not have the pinned owner trust store for the SM-G998B.'
}
# Check access before stopping the temporary recovery services that may be needed to decrypt Data.
Verify-RemoteFile $remoteZip $package.Length $ExpectedArchiveSha256

$releaseTag = $Release.ToLowerInvariant()
$marker = "P3S_OWNER_ROM_${Release}_PREFLIGHT_CLEAR"
$preflightName = "p3s-$releaseTag-owner-signed-preflight.zip"
$preflight = if ($Release -eq 'RC7') {
    Join-Path $package.DirectoryName $preflightName
} else { Join-Path $PSScriptRoot "owner-recovery/$preflightName" }
$preflightReceipt = Get-Content -Raw -LiteralPath "$preflight.receipt.json" | ConvertFrom-Json
$expectedPreflight = if ($Release -eq 'RC7') {
    (Get-Content -Raw -LiteralPath $Proof | ConvertFrom-Json).preflight_sha256
} else { 'b93d24e88af31546fc0506b96ae6aec41c4caba1de34777b0d2c6e12852d761d' }
if ($preflightReceipt.marker -cne $marker -or $preflightReceipt.signer.certificate_sha256 -ne $owner -or
    $preflightReceipt.archive_sha256 -ne $expectedPreflight -or
    (Get-FileHash -LiteralPath $preflight -Algorithm SHA256).Hash -ne $preflightReceipt.archive_sha256) {
    throw 'The owner-signed no-write preflight failed its host proof checks.'
}
& (Join-Path $PSScriptRoot 'Enter-P3sSideload.ps1') -Project $project -PrepareOnly
$remotePreflight = "/tmp/$preflightName"
Invoke-Phone push -Z $preflight $remotePreflight
Verify-RemoteFile $remotePreflight $preflightReceipt.bytes $preflightReceipt.archive_sha256

function Install-ReadLog([string]$Path) {
    $before = (Invoke-Phone shell -T -n 'cat /tmp/recovery.log') -join "`n"
    Invoke-Phone shell -T -n "fox install '$Path'" | Out-Host
    $after = (Invoke-Phone shell -T -n 'cat /tmp/recovery.log') -join "`n"
    if (!$after.StartsWith($before, [StringComparison]::Ordinal)) { throw 'The recovery log changed during the install.' }
    $newLog = $after.Substring($before.Length)
    $start = $newLog.LastIndexOf("Installing ZIP file '", [StringComparison]::OrdinalIgnoreCase)
    if ($start -lt 0 -or !$newLog.Substring($start).StartsWith("Installing ZIP file '$Path'", [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Recovery did not log a new install of the selected archive.'
    }
    $entry = $newLog.Substring($start)
    if ($entry -notmatch '(?i)ZIP signature verified successfully' -or $entry -notmatch '(?i)script succeeded: result') {
        throw 'Recovery did not verify the package signature and report script success.'
    }
    $entry
}

$preflightRun = Install-ReadLog $remotePreflight
if ($preflightRun -notmatch ([regex]::Escape($marker) + '\s*script succeeded: result')) {
    throw 'The exact owner-signed device preflight did not succeed.'
}
# Reapply the recovery mount guard immediately before opening the full local ZIP.
& (Join-Path $PSScriptRoot 'Enter-P3sSideload.ps1') -Project $project -PrepareOnly
Invoke-Phone shell -T -n "test -f '$remoteZip' && test ! -L '$remoteZip'" | Out-Null
Install-ReadLog $remoteZip | Out-Null
& (Join-Path $PSScriptRoot 'Capture-P3sFlash.ps1') -Project $project `
    -ArchiveReceipt "$($package.FullName).receipt.json" -OutputFile $OutputFile -InternalMedia
$result = Get-Content -Raw -LiteralPath $OutputFile | ConvertFrom-Json
if (!$result.ready_to_boot) { throw 'The OrangeFox install did not pass the live partition readbacks.' }
"$Release passed the local OrangeFox install and live readbacks. Recovery is ready to reboot."
