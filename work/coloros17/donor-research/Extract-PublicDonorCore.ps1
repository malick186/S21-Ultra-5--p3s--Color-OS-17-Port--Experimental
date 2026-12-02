$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$source = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'resolved-eu-donor.local.json') | ConvertFrom-Json
$manifest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'eu-donor-range-manifest.json') | ConvertFrom-Json
$address = [Uri]$source.url
if ($address.Scheme -ne 'https' -or $address.Host -ne $manifest.cdn -or $source.version -ne $manifest.version -or
    $source.md5 -ne $manifest.archive_md5_published -or $manifest.uses_source_operations) {
    throw 'Donor URL or build verification failed.'
}

$coreNames = @('system', 'system_ext', 'product')
$records = foreach ($name in $coreNames) {
    $record = @($manifest.partitions | Where-Object { $_.name -eq $name })
    if ($record.Count -ne 1 -or $record[0].image_bytes -le 0 -or $record[0].sha256 -notmatch '^[0-9a-f]{64}$') {
        throw "Missing verified partition metadata for $name."
    }
    $record[0]
}

$project = Split-Path -Parent $PSScriptRoot
$targetRoot = Join-Path $project 'firmware\donor-eu203'
$images = Join-Path $targetRoot 'core-images'
$tool = Join-Path $PSScriptRoot 'xishang-v0.1.6-windows\payload-dumper-windows-amd64-v3.exe'
New-Item -ItemType Directory -Path $images -Force | Out-Null

$waiting = foreach ($record in $records) {
    $image = Join-Path $images ($record.name + '.img')
    if (Test-Path -LiteralPath $image -PathType Leaf) {
        $file = Get-Item -LiteralPath $image
        if ($file.Length -eq $record.image_bytes -and (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -eq $record.sha256) {
            Write-Host "Keeping verified $($record.name).img"
            continue
        }
        $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffff')
        Rename-Item -LiteralPath $image -NewName ($file.Name + '.' + $stamp + '.partial')
    }
    $record.name
}

if ($waiting) {
    $log = Join-Path $targetRoot ('extract-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmss') + '.log')
    & $tool extract $address.OriginalString --partitions ($waiting -join ',') --out $images --workers 2 --http-workers 2 2>&1 |
        ForEach-Object { ([string]$_) -replace 'https?://[^\s"'']+', '[signed URL redacted]' } |
        Tee-Object -LiteralPath $log
    if ($LASTEXITCODE -ne 0) {
        throw "OTA extraction returned exit $LASTEXITCODE. A later attempt can keep verified images."
    }
}

$verified = foreach ($record in $records) {
    $image = Get-Item -LiteralPath (Join-Path $images ($record.name + '.img'))
    $hash = (Get-FileHash -LiteralPath $image.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($image.Length -ne $record.image_bytes -or $hash -ne $record.sha256) {
        throw "Image size or manifest SHA-256 did not match for $($record.name)."
    }
    [pscustomobject]@{ name = $record.name; bytes = $image.Length; sha256 = $hash }
}
$verified | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $targetRoot 'verified-core-images.json') -Encoding utf8
$verified
