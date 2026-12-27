#requires -Version 7.0
# Package exactly one Build-Windows output tree using a pinned portable NSIS.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Kit,
    [Parameter(Mandatory)][string]$OutputFile,
    [string]$Cache = (Join-Path $PSScriptRoot '..\..\..\artifacts\download-cache')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\Inputs.ps1"
if (!$IsWindows -or ![IO.Path]::IsPathFullyQualified($Kit) -or
    ![IO.Path]::IsPathFullyQualified($OutputFile) -or ![IO.Path]::IsPathFullyQualified($Cache) -or
    !(Test-Path -LiteralPath $Kit -PathType Container) -or (Test-Path -LiteralPath $OutputFile)) {
    throw 'Expected absolute paths, an existing kit and an unused output path.'
}
$Kit = [IO.Path]::GetFullPath($Kit).TrimEnd('\')
$OutputFile = [IO.Path]::GetFullPath($OutputFile)
$Cache = [IO.Path]::GetFullPath($Cache)
$version = (Get-Item -LiteralPath "$Kit\WirePilot.exe").VersionInfo.ProductVersion
if ($version -cnotmatch '^\d+\.\d+\.\d+$' -or
    [IO.Path]::GetFileName($OutputFile) -cne "WirePilot-$version-windows-x64.exe") {
    throw 'Expected WirePilot-X.Y.Z-windows-x64.exe matching the desktop product version.'
}

# No wildcard File directives. Package only named, hashed inputs. The same
# list drives uninstall, so unrelated files are never removed recursively.
$required = @('WirePilot.exe', 'LICENSE', 'THIRD_PARTY.md', 'notices.txt',
    'bin\sing-box.exe', 'bin\wirepilot-bridge.exe', 'bin\wp-manager.exe',
    'bin\openconnect\vpnc-script-win.js')
$bridge = Read-BinaryManifest "$PSScriptRoot\..\..\bridge-windows.sha256" 3
$vpn = Read-BinaryManifest "$PSScriptRoot\..\..\openconnect\windows-amd64.sha256" 16
$required += @($bridge.Keys | ForEach-Object { "bin\$_" })
$required += @($vpn.Keys | ForEach-Object { "bin\openconnect\$_" })
$files = @{}
foreach ($line in Get-Content -LiteralPath "$Kit\SHA256SUMS.txt") {
    if ($line -notmatch '^([a-f0-9]{64})  (.+)$') { throw 'Malformed kit manifest.' }
    $hash, $name = $Matches[1], $Matches[2]
    if ($name -cnotin $required -and $name -cnotmatch '^licenses\\(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*\\)*[A-Za-z0-9_-][A-Za-z0-9_.-]*$') {
        throw 'Unexpected entry in kit manifest.'
    }
    $files.Add($name, $hash)
}
foreach ($name in $required) {
    if (!$files.ContainsKey($name)) { throw "Missing kit file: $name" }
}
$files.Add('SHA256SUMS.txt', (Get-FileHash -LiteralPath "$Kit\SHA256SUMS.txt").Hash)
foreach ($name in $files.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $Kit $name)).Hash -ine $files[$name]) { throw "Kit file changed: $name" }
}
$null = [IO.Directory]::CreateDirectory($Cache)
$archive = Get-VerifiedInput $Cache 'nsis-3.13.zip' @(
    'https://github.com/tauri-apps/binary-releases/releases/download/nsis-3.13/nsis-3.13.zip'
    'https://downloads.sourceforge.net/project/nsis/NSIS%203/3.13/nsis-3.13.zip'
) 'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8'
$work = Join-Path $Cache "nsis-$([Guid]::NewGuid())"
$null = New-Item -ItemType Directory -Path $work
$oldDir = $env:NSISDIR
try {
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $work)
    $env:NSISDIR = Join-Path $work 'nsis-3.13'
    $compiler = Join-Path $env:NSISDIR 'Bin\makensis.exe'
    if ((Get-FileHash -LiteralPath $compiler).Hash -ine '65343c225ec88393cc4453b0963caf63f763f42f48cb55736d51893ff2e29d4a') {
        throw 'Wrong NSIS compiler.'
    }
    $manifest = Join-Path $work 'Payload.nsh'
    $names = @($files.Keys | Sort-Object)
    $folders = @{}
    $lines = @(
        '!macro InstallFiles'
        foreach ($name in $names) {
            $folder = [IO.Path]::GetDirectoryName($name)
            '  SetOutPath "$Stage\' + $folder + '"'
            '  File "${KIT}\' + $name + '"'
            while ($folder) {
                $folders[$folder] = $true
                $folder = [IO.Path]::GetDirectoryName($folder)
            }
        }
        '!macroend'
        '!macro RemoveFiles'
        foreach ($name in $names) { '  Delete "$Stage\' + $name + '"' }
        foreach ($folder in ($folders.Keys | Sort-Object -Descending)) { '  RMDir "$Stage\' + $folder + '"' }
        '  Delete "$Stage\Uninstall.exe"'
        '  RMDir "$Stage"'
        '!macroend'
    )
    Set-Content -LiteralPath $manifest -Encoding ascii -Value $lines
    $setup = Join-Path $work 'WirePilot-Setup.exe'
    & $compiler /V2 /WX /NOCONFIG /INPUTCHARSET UTF8 "/DVERSION=$version" "/DKIT=$Kit" "/DPAYLOAD=$manifest" "/DOUTPUT=$setup" "$PSScriptRoot\WirePilot.nsi"
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath $setup -PathType Leaf)) { throw 'NSIS packaging failed.' }
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($OutputFile))
    [IO.File]::Copy($setup, $OutputFile, $false)
    Get-FileHash -LiteralPath $OutputFile
} finally {
    if ($null -eq $oldDir) { [Environment]::SetEnvironmentVariable('NSISDIR', [NullString]::Value, 'Process') }
    else { $env:NSISDIR = $oldDir }
    if ([IO.Directory]::GetParent($work).FullName -eq $Cache.TrimEnd('\')) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
