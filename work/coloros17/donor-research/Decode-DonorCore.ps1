param([ValidateSet('system','system_ext','product')][string[]]$Partition = @('system','system_ext','product'))

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$manifest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'eu-donor-range-manifest.json') | ConvertFrom-Json
$root = Join-Path (Split-Path -Parent $PSScriptRoot) 'firmware\donor-eu203'
$images = Join-Path $root 'core-images'
$decoder = Join-Path $PSScriptRoot 'ssut-2.1.0-windows\payload-dumper-go.exe'

function Test-VerifiedImage($Path, $Record) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    return ((Get-Item -LiteralPath $Path).Length -eq $Record.image_bytes -and
        (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash -eq $Record.sha256)
}

$verified = foreach ($name in $Partition) {
    $record = @($manifest.partitions | Where-Object { $_.name -eq $name })
    if ($record.Count -ne 1 -or $record[0].source_needed -or $record[0].sha256 -notmatch '^[0-9a-f]{64}$') {
        throw "Missing build-verified metadata for $name."
    }
    $record = $record[0]
    $final = Join-Path $images ($name + '.img')
    if (-not (Test-VerifiedImage $final $record)) {
        $thinPayload = Join-Path $root "subset-payloads\$name.payload.bin"
        if (-not (Test-Path -LiteralPath $thinPayload -PathType Leaf)) { throw "Selected payload data is not yet staged for $name." }
        $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffff')
        $scratch = Join-Path $root "decoded-$name-$stamp"
        New-Item -ItemType Directory -Path $scratch | Out-Null
        & $decoder -q -c 2 -p $name -o $scratch $thinPayload 2>&1 | ForEach-Object { Write-Host ([string]$_) }
        if ($LASTEXITCODE -ne 0) { throw "Payload decoder failed for $name." }
        $candidate = Join-Path $scratch ($name + '.img')
        if (-not (Test-VerifiedImage $candidate $record)) { throw "Decoded $name failed size or manifest SHA-256 verification." }
        if (Test-Path -LiteralPath $final) { Rename-Item -LiteralPath $final -NewName ($name + '.img.' + $stamp + '.partial') }
        Move-Item -LiteralPath $candidate -Destination $final
    }
    [pscustomobject]@{name=$name; bytes=$record.image_bytes; sha256=$record.sha256}
}

if ($Partition.Count -eq 3) {
    $verified | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $root 'verified-core-images.json') -Encoding utf8
}
$verified
