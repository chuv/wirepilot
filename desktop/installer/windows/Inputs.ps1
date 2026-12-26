# Download into a private build cache. Refuse changed inputs, including
# successful HTTP responses carrying a mirror's HTML error page.
function Get-VerifiedInput {
    param([string]$Cache, [string]$Name, [string[]]$Urls, [string[]]$Hashes)
    $path = Join-Path $Cache $Name
    if (Test-Path -LiteralPath $path) {
        if ((Get-FileHash -LiteralPath $path).Hash -notin $Hashes) { throw "Cache hash mismatch: $Name" }
        return $path
    }
    $temp = "$path.$([Guid]::NewGuid()).part"
    $curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'
    # A failed mirror may be followed by a working one.
    $PSNativeCommandUseErrorActionPreference = $false
    try {
        foreach ($url in $Urls) {
            & $curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 120 --retry 1 $url -o $temp
            if ($LASTEXITCODE -eq 0 -and (Get-FileHash -LiteralPath $temp).Hash -in $Hashes) {
                [IO.File]::Move($temp, $path)
                return $path
            }
        }
        throw "Cannot fetch a verified copy of $Name"
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

function Read-BinaryManifest([string]$File, [int]$Count) {
    $items = @{}
    foreach ($line in Get-Content -LiteralPath $File) {
        if ($line -notmatch '^([a-f0-9]{64})  ([a-z0-9_-]+\.(dll|sys|exe))$') { throw 'Malformed input manifest.' }
        $items.Add($Matches[2], $Matches[1])
    }
    if ($items.Count -ne $Count) { throw 'Incomplete input manifest.' }
    return $items
}
