param([Parameter(Mandatory)][string]$Project, [switch]$PrepareOnly)

$ErrorActionPreference = 'Stop'
$adb = Join-Path $Project 'tools/platform-tools/adb.exe'
$bootstrap = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'owner-twrp-bootstrap/bootstrap-receipt.json') | ConvertFrom-Json
$trust = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'owner-twrp/owner-recovery-readback.json') | ConvertFrom-Json
$identity = @'
set -eu
test "$(id -u)" = 0
test "$(getprop ro.boot.em.model)" = SM-G998B
test "$(getprop ro.product.device)" = p3s
test "$(getprop ro.boot.bootloader)" = G998BXXSJHZC2
test "$(getprop ro.boot.rp)" = 19
test "$(getprop ro.boot.verifiedbootstate)" = orange
test "$(getprop ro.twrp.version)" = 3.7.1_12-Chiclet_v2
test "$(getprop ro.orangefox.boot)" != 1
sha256sum /dev/block/by-name/recovery /dev/block/by-name/vbmeta /system/etc/security/otacerts.zip
'@
$hashes = @(& $adb -d shell -T -n ($identity -replace "`r", ''))
if ($LASTEXITCODE -ne 0 -or $hashes.Count -ne 3 -or
    ($hashes[0] -split '\s+')[0] -ne $bootstrap.recovery_sha256 -or
    ($hashes[1] -split '\s+')[0] -ne $bootstrap.root_vbmeta_sha256 -or
    ($hashes[2] -split '\s+')[0] -ne $trust.owner_trust_store_sha256) {
    throw 'The live TWRP recovery, bootstrap VBMeta or owner keyring differs from its receipt.'
}

$prepare = @'
set -eu
for target in /tmp/vendor /odm /vendor; do
    if grep -q " $target " /proc/self/mountinfo; then umount "$target"; fi
done
if grep -E ' /(tmp/vendor|vendor|odm|system[^ /]*|product|my_[^ /]*)(/| )' /proc/self/mountinfo; then
    exit 31
fi
queue=/tmp/openrecoveryscript
test ! -L "$queue" || exit 32
if [ -e "$queue" ]; then
    test -f "$queue" || exit 32
    if grep -qEv '^(sideload|set tw_signed_zip_verify 1|[[:space:]]*)$' "$queue"; then exit 33; fi
fi
printf 'set tw_signed_zip_verify 1\n' > "$queue"
echo 'TWRP target mounts are clear and signed ZIP verification is queued'
'@
& $adb -d shell -T -n ($prepare -replace "`r", '')
if ($LASTEXITCODE -ne 0) { throw 'TWRP could not release target mounts or queue signature verification.' }

if ($PrepareOnly) {
    & $adb -d shell -T -n 'twrp set tw_signed_zip_verify 1'
    if ($LASTEXITCODE -ne 0) { throw 'TWRP did not enable ZIP signature verification.' }
    return
}

& $adb -d shell -T -n 'twrp sideload'
for ($step = 0; $step -lt 40; $step++) {
    $state = & $adb -d get-state 2>$null
    if ($LASTEXITCODE -eq 0 -and $state -eq 'sideload') {
        'Verified owner TWRP is serving ADB sideload'
        return
    }
    Start-Sleep -Milliseconds 500
}
throw 'The verified TWRP did not enter ADB sideload.'
