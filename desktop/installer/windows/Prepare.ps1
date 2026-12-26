#requires -Version 7.0
# Extract Windows dependencies as data only. Never invoke a vendor installer.
[CmdletBinding()]
param([string]$BuildRoot = (Join-Path $PSScriptRoot '..\..\..\artifacts'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\Inputs.ps1"
if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($BuildRoot)) { throw 'Expected an absolute Windows build directory.' }
$BuildRoot = [IO.Path]::GetFullPath($BuildRoot)
$cache = Join-Path $BuildRoot 'download-cache'
$null = [IO.Directory]::CreateDirectory($cache)
$work = Join-Path $BuildRoot "extract-$([Guid]::NewGuid())"
$tar = Join-Path ([Environment]::SystemDirectory) 'tar.exe'
$sevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
if (!(Test-Path -LiteralPath $sevenZip)) {
    $sevenZip = (Get-Command -CommandType Application -Name 7z.exe -ErrorAction Stop).Source
}

function Expand-InstallerFiles([string]$Archive, [string]$Directory, [string[]]$Files) {
    $null = [IO.Directory]::CreateDirectory($Directory)
    & $sevenZip e -y "-o$Directory" -- $Archive @Files | Out-Null
    if ($LASTEXITCODE) { throw '7-Zip could not extract all requested files.' }
}

function Expand-FedoraFiles {
    param([string]$Name, [string]$Version, [string]$Package, [string]$Repository, [string]$FedoraHash, [string]$KojiHash, [string[]]$Files)
    $rpm = "mingw64-$Name-$Version.fc44.noarch.rpm"
    $ver, $rel = $Version.Split('-')
    # Koji keeps the unsigned build after the signed update rolls off the
    # mirrors. Check both container hashes and the exact installed DLLs.
    $archive = Get-VerifiedInput $cache $rpm @(
        "https://dl.fedoraproject.org/pub/fedora/linux/$Repository/Packages/m/$rpm"
        "https://kojipkgs.fedoraproject.org/packages/$Package/$ver/$rel.fc44/noarch/$rpm"
        "https://archives.fedoraproject.org/pub/archive/fedora/linux/$Repository/Packages/m/$rpm"
    ) @($FedoraHash, $KojiHash)
    # Windows bsdtar understands RPM, zstd and cpio even with older 7-Zip.
    $paths = @($Files | ForEach-Object { "./usr/x86_64-w64-mingw32/sys-root/mingw/bin/$_" })
    & $tar -xf $archive -C $work @paths
    if ($LASTEXITCODE) { throw "Cannot extract $rpm" }
    foreach ($file in $Files) {
        $source = Join-Path $work "usr\x86_64-w64-mingw32\sys-root\mingw\bin\$file"
        [IO.File]::Copy($source, (Join-Path $work "OpenConnect-9.21\$file"), $false)
    }
}

function Publish-VerifiedFiles([string]$Folder, [hashtable]$Manifest) {
    $dest = Join-Path $BuildRoot "deps\$Folder"
    $null = [IO.Directory]::CreateDirectory($dest)
    foreach ($name in $Manifest.Keys) {
        $source = Join-Path $work "$Folder\$name"
        $path = Join-Path $dest $name
        if ((Get-FileHash -LiteralPath $source).Hash -ine $Manifest[$name]) { throw "Unexpected extracted file: $name" }
        if (![IO.File]::Exists($path)) { [IO.File]::Copy($source, $path, $false) }
        if ((Get-FileHash -LiteralPath $path).Hash -ine $Manifest[$name]) { throw "Unexpected file in deps: $name" }
    }
}

$bridge = Read-BinaryManifest "$PSScriptRoot\..\..\bridge-windows.sha256" 3
$vpn = Read-BinaryManifest "$PSScriptRoot\..\..\openconnect\windows-amd64.sha256" 16
$pb = Get-VerifiedInput $cache 'ProxyBridge-Setup-4.4.0.exe' `
    'https://github.com/InterceptSuite/ProxyBridge/releases/download/v4.4.0_Windows/ProxyBridge-Setup-4.4.0.exe' `
    '9215b580de4e98e8d28c88273137aa642cda05a23eab5ff9fa7c3cf500d24a5a'
$oc = Get-VerifiedInput $cache 'OpenConnect-9.21-GnuTLS.exe' `
    'https://gitlab.com/openconnect/openconnect/-/jobs/artifacts/v9.21/raw/openconnect-installer-MinGW64-GnuTLS.exe?job=persist-windows-builds-for-tagged-releases' `
    '6ee9e8eb9bc59ef70bb0717df7f99703f8a2ccd11d8e45d58a61f9a2e6ef7d00'
$null = New-Item -ItemType Directory -Path $work
try {
    Expand-InstallerFiles $pb "$work\ProxyBridge-4.4.0" @($bridge.Keys)
    $replace = @('libgnutls-30.dll', 'libnettle-8.dll', 'libhogweed-6.dll', 'libwinpthread-1.dll')
    Expand-InstallerFiles $oc "$work\OpenConnect-9.21" @($vpn.Keys | Where-Object { $_ -notin $replace })
    $updates = 'updates/44/Everything/x86_64'
    Expand-FedoraFiles 'gnutls' '3.8.14-1' 'gnutls' $updates `
        'c1064a8484365a5a8e24adbe40b3346acb5e9b06c35d19f40e2524acb838eae6' `
        'e17139e4996c0540adbaae7192249c7ddca79f8b01e41ff6048d8f74a6867373' 'libgnutls-30.dll'
    Expand-FedoraFiles 'nettle' '3.10.2-2' 'mingw-nettle' 'releases/44/Everything/x86_64/os' `
        '9c29eb2ac6f46ebed1120697e5c01f46ad9cec8c65d029bae247cf77405a4259' `
        'b3610e474c3da2ecaefb9f277a5184b5bae05daa5ff3ff9b60f3253fbd63c660' @('libnettle-8.dll', 'libhogweed-6.dll')
    Expand-FedoraFiles 'winpthreads' '13.0.0-4' 'mingw-winpthreads' $updates `
        '8c33f5537463f177f1a6e2d121c9b264541b0dd70c61e07fc42e7b1e6fcaf664' `
        '2755e348e3a20eb2593233fe577bb688a9312df7985e34f72bb60bb801f8d3cf' 'libwinpthread-1.dll'
    Publish-VerifiedFiles 'ProxyBridge-4.4.0' $bridge
    Publish-VerifiedFiles 'OpenConnect-9.21' $vpn
    Write-Output 'Verified 19 Windows dependencies.'
} finally {
    # Only the fresh extraction directory created by this invocation.
    if ([IO.Directory]::GetParent($work).FullName -eq $BuildRoot.TrimEnd('\')) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
