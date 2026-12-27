#requires -Version 7.0
# Build the shared transport on Windows. No service, registry change or network test.
[CmdletBinding()]
param(
    [ValidateSet('windows-amd64','darwin-arm64')]
    [string]$Target = 'windows-amd64',
    [string]$Cache = (Join-Path $PSScriptRoot '..\..\artifacts\core-cache'),
    [string]$Destination = (Join-Path $PSScriptRoot "..\..\artifacts\core-$Target"),
    [switch]$Fetch
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$mac = $Target -eq 'darwin-arm64'
if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($Cache) -or ![IO.Path]::IsPathFullyQualified($Destination) -or
    (Test-Path -LiteralPath $Destination)) { throw 'Expected a new Windows build directory.' }
$Cache = [IO.Path]::GetFullPath($Cache)
$Destination = [IO.Path]::GetFullPath($Destination)
$null = New-Item -ItemType Directory -Force -Path $Cache
$null = New-Item -ItemType Directory -Path $Destination

function Get-VerifiedArchive([string]$Name, [string]$Url, [string]$Hash) {
    $file = Join-Path $Cache $Name
    if (!(Test-Path -LiteralPath $file) -and $Fetch) {
        & curl.exe -q -fsSL --proto '=https' --proto-redir '=https' --max-time 240 --retry 1 $Url -o $file
        if ($LASTEXITCODE) {throw "Download failed for $Name"}
    }
    if ((Get-FileHash -LiteralPath $file).Hash -ine $Hash) {throw "Archive mismatch for $Name"}
    $file
}

function Expand-Source([string]$Repo, [string]$Revision, [string]$Hash, [string]$Path) {
    $file = Get-VerifiedArchive "$Repo.tar.gz" "https://codeload.github.com/hiddify/$Repo/tar.gz/$Revision" $Hash
    $null = New-Item -ItemType Directory -Path $Path -Force
    & (Join-Path ([Environment]::SystemDirectory) tar.exe) -xf $file --strip-components=1 -C $Path
    if ($LASTEXITCODE) {throw "Extraction failed for $Repo"}
}

$old = @{}
$envs = @{
    TEMP=$Cache; TMP=$Cache; GOENV='off'; GOWORK='off'; GOTOOLCHAIN='local'
    GOROOT="$Destination\go"; GOCACHE="$Cache\gocache"; GOPATH="$Cache\gopath"
    GOMODCACHE="$Cache\gopath\pkg\mod"; GONOPROXY='none'
    GOPROXY=$(if ($Fetch) {'https://proxy.golang.org'} else {'off'})
    GOOS='windows'; GOARCH='amd64'; GOAMD64='v1'; GOARM64='v8.0'; CGO_ENABLED='0'
    GOFLAGS='-buildvcs=false -mod=readonly -trimpath'
}
Push-Location -LiteralPath $Destination
try {
    foreach ($key in $envs.Keys) {
        $old[$key] = [Environment]::GetEnvironmentVariable($key,'Process')
        [Environment]::SetEnvironmentVariable($key,$envs[$key],'Process')
    }
    $zip = Get-VerifiedArchive 'go1.26.12.windows-amd64.zip' 'https://go.dev/dl/go1.26.12.windows-amd64.zip' '9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4'
    [IO.Compression.ZipFile]::ExtractToDirectory($zip,$Destination)
    $go = "$env:GOROOT\bin\go.exe"

    # Keep the checkout read-only. The local replacements in go.mod resolve
    # relative to the staged manifest, next to the verified source trees.
    $src = Join-Path $Destination 'source'
    $null = New-Item -ItemType Directory -Path $src
    Copy-Item -LiteralPath "$PSScriptRoot\go.mod","$PSScriptRoot\go.sum" -Destination $src
    Expand-Source 'hiddify-sing-box' '0a02b7729f6a211436bb8bdcd8696c283eb27767' 'f2806067ffa0a68a0026bd5c354c09a966cb58aa98287c2e161c87b11600084c' "$src\hiddify-sing-box"
    Expand-Source 'wireguard-go' 'b12022450359150cfb54790bc7316dee899e2336' 'c090b555e647b12a79ccf82b778502e2b9232264191232e605d6a21e638fb525' "$src\hiddify-sing-box\replace\wireguard-go"

    # Single exit, no outbound group, no autonomous URL or geolocation checks.
    $box = "$src\hiddify-sing-box\box.go"
    $body = [IO.File]::ReadAllText($box).Replace("`t`"github.com/sagernet/sing-box/common/monitoring`"`n",'')
    $begin = $body.IndexOf("`tmonitor, err := monitoring.NewOutboundMonitoring(")
    $end = $body.IndexOf("`tif ntpOptions.Enabled {",$begin)
    [IO.File]::WriteAllText($box, $body.Remove($begin,$end-$begin))
    if ((Get-FileHash -LiteralPath $box).Hash -ine '9d837fa396fdce2bd9aa64dd794ab2919259f47958638158bea410fcf72b334b') {throw 'Unexpected monitoring patch.'}

    # In 1.13 ClientOptions has a timeout but no corresponding JSON setting.
    # Only the provider hostname uses this client. Keep it below SOCKS' 3s.
    $dns = "$src\hiddify-sing-box\dns\router.go"
    $init = 'router.client = NewClient(ClientOptions{'
    [IO.File]::WriteAllText($dns, [IO.File]::ReadAllText($dns).Replace($init, "$init`n`t`tTimeout:          2200 * time.Millisecond,"))
    if ((Get-FileHash -LiteralPath $dns).Hash -ine '70d1336c21f3e59de2206998d53ec8c3121d350195a3f8a0e7daf31c6a85f5ed') {throw 'Unexpected DNS patch.'}

    # Bound the plain TLS dial path as well as the transport wrapper.
    # Only the handshake gets a deadline, not the resulting connection.
    $client = "$src\hiddify-sing-box\common\tls\client.go"
    $dial = "tlsConn, err := aTLS.ClientHandshake(ctx, conn, d.config)"
    $bounded = "handshakeCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)`n`ttlsConn, err := aTLS.ClientHandshake(handshakeCtx, conn, d.config)`n`tcancel()"
    [IO.File]::WriteAllText($client, [IO.File]::ReadAllText($client).Replace($dial, $bounded))
    if ((Get-FileHash -LiteralPath $client).Hash -ine '195b77b833641026ed88b8b1263ce02b4d10f77b12ff248e689c7a0e48af6350') {throw 'Unexpected TLS timeout patch.'}

    Set-Location -LiteralPath $src
    $tags = 'with_quic,with_utls,with_grpc'
    $entry = @("$PSScriptRoot\main.go", "$PSScriptRoot\wireguard.go", "$PSScriptRoot\wg_config.go")
    & $go test -count=1 -tags $tags $entry "$PSScriptRoot\main_test.go" "$PSScriptRoot\wireguard_test.go"
    if ($LASTEXITCODE) {throw 'Offline tests failed.'}
    # Go unit tests above run on the build host. Check the Darwin artifact
    # separately on Apple Silicon with the Rust desktop profile renderer.
    if ($mac) {
        $env:GOOS = 'darwin'
        $env:GOARCH = 'arm64'
        $entry += "$PSScriptRoot\watch_darwin.go"
    }
    $exe = Join-Path $Destination $(if ($mac) { 'sing-box' } else { 'sing-box.exe' })
    & $go build -tags $tags -ldflags '-s -w' -o $exe $entry
    if ($LASTEXITCODE) {throw 'Build failed.'}
    $hash = Get-FileHash -LiteralPath $exe
    if ($hash.Hash -ine (Get-Content -Raw -LiteralPath "$PSScriptRoot\$Target.sha256").Trim()) {throw 'Unexpected desktop core hash.'}
    $hash
} finally {
    Pop-Location
    foreach ($key in $old.Keys) {
        if ($null -eq $old[$key]) {
            [Environment]::SetEnvironmentVariable($key, [NullString]::Value, 'Process')
        } else {
            [Environment]::SetEnvironmentVariable($key, $old[$key], 'Process')
        }
    }
}
