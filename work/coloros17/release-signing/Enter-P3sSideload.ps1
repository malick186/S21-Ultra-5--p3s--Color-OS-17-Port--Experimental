param([Parameter(Mandatory)][string]$Project, [switch]$PrepareOnly, [switch]$OneUIControl)
$ErrorActionPreference = 'Stop'
$adb = Join-Path $Project 'tools/platform-tools/adb.exe'
$proof = Get-Content -Raw -LiteralPath (Join-Path $Project 'release-signing/owner-recovery-bootstrap/bootstrap-receipt.json') |
    ConvertFrom-Json
$expectedVbmeta = $proof.root_vbmeta_sha256
if ($OneUIControl) {
    if (!$PrepareOnly) { throw 'The One UI control uses local verified ZIP installation.' }
    $expectedVbmeta = 'f111567249c567e73230fedbfc768c3b8398568de9efbb027f72d39b98ac619e'
}
$identityCheck = @'
set -eu
test "$(id -u)" = 0
test "$(getprop ro.boot.em.model)" = SM-G998B
test "$(getprop ro.product.device)" = p3s
test "$(getprop ro.boot.bootloader)" = G998BXXSJHZC2
test "$(getprop ro.boot.rp)" = 19
test "$(getprop ro.boot.verifiedbootstate)" = orange
test "$(getprop ro.orangefox.boot)" = 1
sha256sum /dev/block/by-name/recovery /dev/block/by-name/vbmeta
'@
$identity = @(& $adb -d shell -T -n ($identityCheck -replace "`r",''))
if ($LASTEXITCODE -ne 0 -or $identity.Count -ne 2 -or
    ($identity[0] -split '\s+')[0] -ne $proof.recovery_sha256 -or
    ($identity[1] -split '\s+')[0] -ne $expectedVbmeta) {
    throw 'The live device and selected owner recovery configuration failed verification'
}

if ($OneUIControl) {
    # This local package writes only BOOT. The logical partitions can stay mounted.
    & $adb -d shell -T -n 'fox set tw_signed_zip_verify 1'
    if ($LASTEXITCODE -ne 0) { throw 'OrangeFox did not enable ZIP signature verification.' }
    return
}

$releaseVendor = @'
set -eu
for service in p3s-gatekeeper p3s-keymaster p3s-hermesd p3s-tzts p3s-tzdaemon; do
    state=$(getprop "init.svc.$service")
    if [ "$state" = running ]; then setprop ctl.stop "$service"; fi
    attempts=0
    while [ "$(getprop "init.svc.$service")" = running ]; do
        attempts=$((attempts+1))
        test "$attempts" -lt 20 || exit 30
        sleep 0.2
    done
done
for target in /odm /vendor; do
    if grep -q " $target " /proc/self/mountinfo; then umount "$target"; fi
done
if grep -E ' /(vendor|odm|system[^ /]*|product|my_[^ /]*)(/| )' /proc/self/mountinfo; then
    exit 31
fi
queue=/tmp/openrecoveryscript
test ! -L "$queue" || exit 32
if [ -e "$queue" ]; then
    test -f "$queue" || exit 32
    if grep -qEv '^(sideload|set tw_signed_zip_verify 1|[[:space:]]*)$' "$queue"; then
        exit 33
    fi
fi
# OrangeFox appends the next command to this queue. Drop only our completed commands.
printf 'set tw_signed_zip_verify 1\n' > "$queue"
echo 'Vendor, ODM and other target mounts are clear'
'@
& $adb -d shell -T -n ($releaseVendor -replace "`r",'')
if ($LASTEXITCODE -ne 0) { throw 'Could not clear the target mounts and stage the verified sideload queue' }

if ($PrepareOnly) {
    & $adb -d shell -T -n 'fox set tw_signed_zip_verify 1'
    if ($LASTEXITCODE -ne 0) { throw 'OrangeFox did not enable ZIP signature verification.' }
    return
}

# The recovery UI stops its normal ADB daemon when entering sideload.
& $adb -d shell -T -n 'fox sideload'
for ($step = 0; $step -lt 40; $step++) {
    $state = & $adb -d get-state 2>$null
    if ($LASTEXITCODE -eq 0 -and $state -eq 'sideload') {
        'Verified owner recovery is serving ADB sideload'
        return
    }
    Start-Sleep -Milliseconds 500
}
throw 'The verified recovery did not enter ADB sideload'
