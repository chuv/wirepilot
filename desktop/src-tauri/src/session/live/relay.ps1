# Embedded in the Windows desktop build. No path is parsed as code.
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$base = $env:WP_ID
$path = $env:WP_RELAY
$mode = $env:WP_OPERATION
if ($base -notmatch '\AWirePilot-[a-f0-9-]{36}\z' -or
    $path -notmatch '\A[a-z]:\\.+\\bin\\wirepilot-bridge\.exe\z' -or
    $mode -notin 'tcp','both','remove','add_udp','remove_udp') { exit 1 }
$target = @{PolicyStore='ActiveStore'}
$made = @()
try {
    Import-Module "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules\NetSecurity\NetSecurity.psd1"
    if ($mode -in 'remove','remove_udp') {
        foreach ($kind in 'TCP','UDP') {
            if ($mode -eq 'remove_udp' -and $kind -eq 'TCP') {continue}
            $name = "$base-$kind"
            $entry = Get-NetFirewallRule @target -Name $name -ErrorAction SilentlyContinue
            if ($entry) {
                if (($entry | Get-NetFirewallApplicationFilter).Program -ine $path) {throw 'Unexpected application.'}
                Remove-NetFirewallRule @target -Name $name
            }
        }
        exit 0
    }
    # Reclaim only a previous interrupted session belonging to this binary.
    $stale = if ($mode -ne 'add_udp') {Get-NetFirewallRule @target -Group 'WirePilot.Session' -ErrorAction SilentlyContinue}
    foreach ($entry in $stale) {
        if ($entry.Name -match '\AWirePilot-[a-f0-9-]{36}-(TCP|UDP)\z' -and
            ($entry | Get-NetFirewallApplicationFilter).Program -ieq $path) {
            Remove-NetFirewallRule @target -Name $entry.Name
        }
    }
    foreach ($kind in 'TCP','UDP') {
        if ($kind -eq 'UDP' -and $mode -eq 'tcp') {continue}
        if ($kind -eq 'TCP' -and $mode -eq 'add_udp') {continue}
        $port = if ($kind -eq 'TCP') {34010} else {34011}
        $name = "$base-$kind"
        $options = @{
            Name=$name; DisplayName="WirePilot relay $kind"; Group='WirePilot.Session'
            Direction='Inbound'; Action='Allow'; Protocol=$kind; LocalPort=$port
            Program=$path; InterfaceType=@('Wired','Wireless'); EdgeTraversalPolicy='Block'
        }
        $null = New-NetFirewallRule @target @options
        $made += $name
    }
    exit 0
} catch {
    foreach ($name in $made) { Remove-NetFirewallRule @target -Name $name -ErrorAction SilentlyContinue }
    exit 1
}
