param(
    [Parameter(Mandatory)][string]$Serial,
    [Parameter(Mandatory)][string]$Snapshot,
    [Parameter(Mandatory)][string]$Receipt,
    [ValidateRange(0, 11744051200)][long]$SuperOffset = 0
)

$ErrorActionPreference = 'Stop'
$adb = (Resolve-Path (Join-Path $PSScriptRoot '../tools/platform-tools/adb.exe')).Path
$manifest = Get-Content -Raw -LiteralPath $Receipt | ConvertFrom-Json
if ($manifest.model -ne 'SM-G998B' -or $manifest.bootloader -ne 'G998BXXSJHZC2' -or
    $manifest.android_build -ne 'S942BXXU5CZJJ' -or $manifest.userdata_included -ne $false) {
    throw 'Unexpected rollback receipt.'
}
if ((& $adb -s $Serial get-state) -ne 'recovery') { throw 'The target must be in TWRP recovery.' }
$identity = @'
set -eu
test "$(id -u)" = 0
test "$(getprop ro.boot.em.model)" = SM-G998B
test "$(getprop ro.boot.bootloader)" = G998BXXSJHZC2
test "$(getprop ro.twrp.version)" = 3.7.1_12-Chiclet_v2
sha256sum /dev/block/by-name/boot /dev/block/by-name/dtbo /dev/block/by-name/vbmeta /dev/block/by-name/vbmeta_system /dev/block/by-name/recovery
'@
$readback = @(& $adb -s $Serial shell -T -n ($identity -replace "`r", ''))
$preserved = @('boot', 'dtbo', 'vbmeta', 'vbmeta_system', 'recovery')
if ($LASTEXITCODE -ne 0 -or $readback.Count -ne $preserved.Count) { throw 'Recovery identity check failed.' }
for ($index = 0; $index -lt $preserved.Count; $index++) {
    if (($readback[$index] -split '\s+')[0] -ne $manifest.partitions.($preserved[$index]).sha256) {
        throw "Unexpected hash for $($preserved[$index])."
    }
}

$parts = [ordered]@{ super = $manifest.super; vendor_boot = $manifest.partitions.vendor_boot }
if ($SuperOffset % 1MB -or $SuperOffset -gt $manifest.super.bytes) { throw 'Invalid super resume offset.' }
foreach ($name in $parts.Keys) {
    $entry = $parts[$name]
    $file = Get-Item -LiteralPath (Join-Path $Snapshot "$name.img")
    if ($file.Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $entry.sha256) {
        throw "Rollback image failed host verification for $name."
    }
    $device = "/dev/block/by-name/$name"
    $size = & $adb -s $Serial shell -T -n "blockdev --getsize64 '$device'"
    if ($LASTEXITCODE -ne 0 -or $size -ne "$($entry.bytes)") { throw "Unexpected target size for $name." }
}

$mountCheck = @'
grep -E ' /(system|system_root|system_ext|vendor|product|odm|my_[^ /]+|tmp/vendor)(/| )| - [^ ]+ /dev/block/(dm-|mapper/)' /proc/self/mountinfo || [ "$?" = 1 ]
'@
$mounted = & $adb -s $Serial shell -T -n ($mountCheck -replace "`r", '')
if ($LASTEXITCODE -ne 0 -or $mounted) { throw "Unmount mapped ROM targets before rollback: $mounted" }

foreach ($name in $parts.Keys) {
    $device = "/dev/block/by-name/$name"
    $file = Get-Item -LiteralPath (Join-Path $Snapshot "$name.img")
    "Restoring $name ($($file.Length) bytes)"
    $startOffset = if ($name -eq 'super') { $SuperOffset } else { 0L }
    if ($startOffset) {
        $prefixFile = $file.OpenRead()
        $prefixHash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
        try {
            $buffer = [byte[]]::new(4MB)
            for ([long]$left = $startOffset; $left -gt 0; $left -= $count) {
                $count = $prefixFile.Read($buffer, 0, [int][Math]::Min([long]$buffer.Length, $left))
                if ($count -le 0) { throw 'Unexpected end of the rollback image prefix.' }
                $prefixHash.AppendData($buffer, 0, $count)
            }
            $expected = [Convert]::ToHexString($prefixHash.GetHashAndReset())
        } finally {
            $prefixHash.Dispose()
            $prefixFile.Dispose()
        }
        $countBlocks = [long]($startOffset / 1MB)
        $actual = & $adb -s $Serial shell -T -n "dd if='$device' bs=1048576 count=$countBlocks status=none | sha256sum"
        if ($LASTEXITCODE -ne 0 -or ($actual -split '\s+')[0] -ne $expected) { throw 'Partial super readback cannot verify the requested resume offset.' }
        "Verified the existing super prefix through byte $startOffset"
    }
    if ($file.Length % 1MB) { throw "Rollback image for $name is not aligned to 1 MiB." }
    $temporary = New-TemporaryFile
    $remote = & $adb -s $Serial shell -T -n 'mktemp /tmp/p3s-rc8-rollback.XXXXXX'
    if ($LASTEXITCODE -ne 0 -or $remote -notmatch '^/tmp/p3s-rc8-rollback\.[A-Za-z0-9]{6}$') { throw 'Could not allocate a recovery RAM file.' }
    $inputFile = $file.OpenRead()
    try {
        $inputFile.Position = $startOffset
        $buffer = [byte[]]::new(4MB)
        for ([long]$offset = $startOffset; $offset -lt $file.Length; $offset += 256MB) {
            $bytes = [Math]::Min([long]256MB, [long]($file.Length - $offset))
            $part = [IO.File]::Open($temporary.FullName, [IO.FileMode]::Create)
            try {
                for ([long]$remaining = $bytes; $remaining -gt 0; $remaining -= $count) {
                    $count = $inputFile.Read($buffer, 0, [int][Math]::Min([long]$buffer.Length, $remaining))
                    if ($count -le 0) { throw "Unexpected end of the backed-up $name image." }
                    $part.Write($buffer, 0, $count)
                }
            } finally { $part.Dispose() }
            $digest = (Get-FileHash -LiteralPath $temporary.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            & $adb -s $Serial push -Z $temporary.FullName $remote
            if ($LASTEXITCODE -ne 0) { throw "ADB transfer failed at $name byte $offset." }
            $seek = [long]($offset / 1MB)
            $write = "test `$(stat -c %s '$remote') = '$bytes' && test `$(sha256sum '$remote' | cut -d ' ' -f 1) = '$digest' && dd if='$remote' of='$device' bs=1048576 seek=$seek conv=notrunc status=none"
            & $adb -s $Serial shell -T -n $write
            if ($LASTEXITCODE -ne 0) { throw "Recovery write failed at $name byte $offset." }
            "Restored $name through byte $($offset + $bytes)"
        }
    } finally {
        $inputFile.Dispose()
        Remove-Item -LiteralPath $temporary.FullName -ErrorAction SilentlyContinue
        & $adb -s $Serial shell -T -n "rm -f '$remote'" | Out-Null
    }
    $actual = & $adb -s $Serial shell -T -n "sync && sha256sum '$device'"
    if ($LASTEXITCODE -ne 0 -or ($actual -split '\s+')[0] -ne $parts[$name].sha256) {
        throw "Recovery readback failed for $name."
    }
    "Verified restored $name"
}
