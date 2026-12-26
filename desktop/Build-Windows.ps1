#requires -Version 7.0
# Assemble a Windows x64 build from local inputs. No installation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination,
    [string]$BuildRoot = (Join-Path $PSScriptRoot '..\artifacts'),
    [string]$Media = (Join-Path $BuildRoot 'deps')
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest

if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($BuildRoot) -or ![IO.Path]::IsPathFullyQualified($Media) -or
    !(Test-Path -LiteralPath $BuildRoot -PathType Container) -or !(Test-Path -LiteralPath $Media -PathType Container) -or
    ![IO.Path]::IsPathFullyQualified($Destination) -or (Test-Path -LiteralPath $Destination)) {
    throw 'Expected Windows, absolute build and dependency directories and a new absolute destination.'
}
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
$Media = [IO.Path]::GetFullPath($Media)
$Destination = [IO.Path]::GetFullPath($Destination)
$inputs = [ordered]@{
  'sing-box.exe'=(Get-Content -Raw -LiteralPath "$PSScriptRoot\core\windows-amd64.sha256").Trim()
}
foreach ($line in Get-Content -LiteralPath "$PSScriptRoot\bridge-windows.sha256") {
    if ($line -cnotmatch '^([0-9a-f]{64})  ([a-zA-Z0-9]+\.(?:dll|sys))$') {throw 'Invalid bridge manifest.'}
    $inputs.Add($Matches[2], $Matches[1])
}
if ($inputs.Count -ne 4) {throw 'Incomplete bridge manifest.'}
$paths=@{}
$vpn = @{}
$vpnHashes = @{}
foreach ($line in Get-Content -LiteralPath "$PSScriptRoot\openconnect\windows-amd64.sha256") {
    if ($line -cnotmatch '^([0-9a-f]{64})  ([a-z0-9_-]+\.(?:dll|exe))$') {throw 'Invalid OpenConnect manifest.'}
    $name = $Matches[2]
    $path = Join-Path $Media "OpenConnect-9.21\$name"
    if ((Get-FileHash -LiteralPath $path).Hash -ine $Matches[1]) {throw "Invalid OpenConnect component $name"}
    $vpn.Add($name, $path)
    $vpnHashes.Add($name, $Matches[1])
}
if ($vpn.Count -ne 16) {throw 'Incomplete OpenConnect manifest.'}
$vpn.Add('vpnc-script-win.js', "$PSScriptRoot\openconnect\vpnc-script-win.js")
$vpnHashes.Add('vpnc-script-win.js', (Get-FileHash -LiteralPath $vpn['vpnc-script-win.js']).Hash)
foreach ($name in $inputs.Keys) {
    $base=if($name -eq 'sing-box.exe'){Join-Path $BuildRoot 'core-windows-amd64'}else{Join-Path $Media 'ProxyBridge-4.4.0'}
    $file=Join-Path $base $name
    if ((Get-FileHash -LiteralPath $file).Hash -ine $inputs[$name]) {throw "Invalid image $name"}
    $paths[$name]=$file
}
$previous=@{}
foreach($key in 'CARGO_TARGET_DIR','CARGO_NET_OFFLINE','CARGO_ENCODED_RUSTFLAGS','WIREPILOT_MANAGER_SHA256','WIREPILOT_BRIDGE_SHA256','TEMP','TMP'){
    $previous[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
}
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try{
    $env:CARGO_NET_OFFLINE='true'
    # Rust embeds source locations in panic messages. Keep the builder's
    # home, dependency cache and workspace paths out of the shipped images.
    # Encoded flags preserve spaces and take priority over .cargo/config.toml.
    $flags = @('-C','target-feature=+crt-static')
    if ($env:CARGO_ENCODED_RUSTFLAGS) {
        $flags = $env:CARGO_ENCODED_RUSTFLAGS.Split([char]31)
    } elseif ($env:RUSTFLAGS) {
        $flags = $env:RUSTFLAGS.Trim() -split '\s+'
    }
    $flags += "--remap-path-prefix=$HOME=/home/build"
    if ($env:CARGO_HOME) { $flags += "--remap-path-prefix=$env:CARGO_HOME=/cargo" }
    $flags += "--remap-path-prefix=$PWD=/source"
    $flags += "--remap-path-prefix=$BuildRoot=/artifacts"
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
    $env:TEMP=$BuildRoot
    $env:TMP=$BuildRoot
    $env:CARGO_TARGET_DIR=Join-Path $BuildRoot 'manager\target'
    cargo build --offline --locked --release --features desktop --bin wirepilot --bin wirepilot-bridge
    if ($LASTEXITCODE) {throw 'Manager or bridge build failed.'}
    $paths['wp-manager.exe'] = Join-Path $env:CARGO_TARGET_DIR 'release\wirepilot.exe'
    $paths['wirepilot-bridge.exe'] = Join-Path $env:CARGO_TARGET_DIR 'release\wirepilot-bridge.exe'
    $env:WIREPILOT_MANAGER_SHA256 = (Get-FileHash -LiteralPath $paths['wp-manager.exe']).Hash
    $env:WIREPILOT_BRIDGE_SHA256 = (Get-FileHash -LiteralPath $paths['wirepilot-bridge.exe']).Hash
    $inputs.Add('wp-manager.exe', $env:WIREPILOT_MANAGER_SHA256)
    $inputs.Add('wirepilot-bridge.exe', $env:WIREPILOT_BRIDGE_SHA256)
    Set-Location -LiteralPath $PSScriptRoot
    $env:CARGO_TARGET_DIR=Join-Path $BuildRoot 'desktop\target'
    npm --offline run build
    if ($LASTEXITCODE) {throw 'WebView build failed.'}
    cargo build --offline --locked --release --manifest-path src-tauri/Cargo.toml
    if ($LASTEXITCODE) {throw 'Desktop build failed.'}
    $null=New-Item -ItemType Directory -Path $Destination
    $bin=New-Item -ItemType Directory -Path (Join-Path $Destination 'bin')
    $client = New-Item -ItemType Directory -Path (Join-Path $bin.FullName 'openconnect')
    foreach ($name in $vpn.Keys) {
        $dest = Join-Path $client.FullName $name
        Copy-Item -LiteralPath $vpn[$name] -Destination $dest
        if ((Get-FileHash -LiteralPath $dest).Hash -ine $vpnHashes[$name]) {throw "OpenConnect file changed: $name"}
    }
    foreach ($name in $paths.Keys) {
        $dest=Join-Path $bin.FullName $name
        Copy-Item -LiteralPath $paths[$name] -Destination $dest
        if ((Get-FileHash -LiteralPath $dest).Hash -ine $inputs[$name]) {throw "Unexpected file change: $name"}
    }
    Copy-Item -LiteralPath "$env:CARGO_TARGET_DIR\release\wirepilot-desktop.exe" -Destination "$Destination\WirePilot.exe"
    Copy-Item -LiteralPath 'dist\notices.txt' -Destination $Destination
    Copy-Item -LiteralPath '..\LICENSE','..\THIRD_PARTY.md' -Destination $Destination
    $version=(Get-Content -Raw -LiteralPath 'package.json' | ConvertFrom-Json).version
    if ((Get-Item -LiteralPath "$Destination\WirePilot.exe").VersionInfo.ProductVersion -ne $version) {throw 'Version mismatch.'}
    (Get-ChildItem -LiteralPath $Destination -Recurse -File | Sort-Object FullName | ForEach-Object {
        (Get-FileHash -LiteralPath $_.FullName).Hash+'  '+[IO.Path]::GetRelativePath($Destination,$_.FullName)
    }) | Set-Content -LiteralPath "$Destination\SHA256SUMS.txt" -Encoding utf8
    Get-FileHash -LiteralPath "$Destination\WirePilot.exe"
} finally {
    Pop-Location
    foreach ($key in $previous.Keys) {
        if ($null -eq $previous[$key]) {
            [Environment]::SetEnvironmentVariable($key, [NullString]::Value, 'Process')
        } else {
            [Environment]::SetEnvironmentVariable($key, $previous[$key], 'Process')
        }
    }
}
