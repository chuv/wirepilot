# Embedded Windows PowerShell, no script file on disk. Only exit codes cross
# back into WirePilot: 10 missing, 11 current, 12 older, 20 conflict,
# 21 not elevated, 22 unavailable. Never run or stop the task from here.
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'

function Test-PackagePath([string]$path) {
    if (!$path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {return $false}
    $suffix = $path.Substring($root.Length)
    return $suffix -cmatch '\A[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{64}\\WirePilot\.exe\z'
}

function Test-ProtectedTask($task) {
    # Require admin ownership as well as an ACL that cannot be changed by
    # the filtered interactive token. Check the actual object, not its XML.
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(5))
    if ($sd.Owner.Value -notin @('S-1-5-32-544', 'S-1-5-18') -or !$sd.DiscretionaryAcl) {return $false}
    $read = $false
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed -or
            $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None) {return $false}
        $who = $ace.SecurityIdentifier.Value
        if ($who -in @('S-1-5-32-544', 'S-1-5-18')) {continue}
        if ($who -ne $sid -or $ace.AccessMask -notin @(0x120089, 0x80000000)) {return $false}
        $read = $true
    }
    return $read
}

function Test-LoginUser([string]$userId) {
    if ($userId -eq $sid -or $userId -eq $identity.Name) {return $true}
    # Scheduler can return just the local account name for Principal.UserId.
    # Resolve it back to a SID before accepting even an exact short name.
    if (!$userId -or $userId -ne $identity.Name.Split('\')[-1]) {return $false}
    try {
        return [Security.Principal.NTAccount]::new($userId).Translate(
            [Security.Principal.SecurityIdentifier]).Value -eq $sid
    } catch {return $false}
}

function Get-LoginRegistration {
    try { $task = $folder.GetTask($name) } catch {
        if ($_.Exception.GetBaseException().HResult -in @(0x80070002, 0x80070003)) {return 10}
        throw
    }
    $definition = $task.Definition
    $principal = $definition.Principal
    $settings = $definition.Settings
    if ($task.Path -cne ('\' + $name) -or !$task.Enabled -or
        $definition.RegistrationInfo.Source -cne $marker -or
        $definition.Triggers.Count -ne 1 -or $definition.Actions.Count -ne 1 -or
        $principal.LogonType -ne 3 -or $principal.RunLevel -ne 1 -or
        !$settings.Enabled -or $settings.Hidden -or $settings.AllowDemandStart -or
        $settings.DisallowStartIfOnBatteries -or $settings.StopIfGoingOnBatteries -or
        $settings.ExecutionTimeLimit -ne 'PT0S' -or $settings.MultipleInstances -ne 2 -or
        $settings.RunOnlyIfIdle -or $settings.RunOnlyIfNetworkAvailable) {return 20}
    $trigger = $definition.Triggers.Item(1)
    $action = $definition.Actions.Item(1)
    if (!(Test-LoginUser $principal.UserId) -or $trigger.Type -ne 9 -or
        !$trigger.Enabled -or !(Test-LoginUser $trigger.UserId) -or
        $trigger.StartBoundary -or $trigger.EndBoundary -or $trigger.Repetition.Interval -or
        ($trigger.Delay -and $trigger.Delay -notin @('PT0S','PT10S')) -or $trigger.ExecutionTimeLimit -ne 'PT0S' -or
        $action.Type -ne 0 -or $action.Arguments -or !(Test-PackagePath $action.Path) -or
        $action.WorkingDirectory -ine [IO.Path]::GetDirectoryName($action.Path) -or
        !(Test-ProtectedTask $task)) {return 20}
    if ($action.Path -ieq $target) {return 11}
    return 12
}

try {
    $operation = [Console]::ReadLine()
    $target = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::ReadLine()))
    if ($operation -cnotin @('query', 'register', 'remove')) {exit 22}
    $programFiles = [Microsoft.Win32.Registry]::GetValue(
        'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramFilesDir', $null)
    if ($programFiles -notmatch '\A[A-Za-z]:\\[^\x22%\x00-\x1f]+\z') {exit 22}
    $root = $programFiles.TrimEnd('\') + '\WirePilot\'
    if (!(Test-PackagePath $target)) {exit 22}
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $sid = $identity.User.Value
    if (!$sid -or $identity.IsAnonymous -or $identity.IsSystem -or
        $sid -in @('S-1-5-19','S-1-5-20') -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
        exit 22
    }
    if ($operation -ne 'query' -and ![Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {exit 21}

    $name = 'WirePilot-Login-' + $sid
    $marker = 'WirePilot.Desktop.Login.v1/' + $sid
    $service = [Activator]::CreateInstance([type]::GetTypeFromProgID('Schedule.Service', $true))
    $service.Connect()
    $folder = $service.GetFolder('\')
    $state = Get-LoginRegistration
    if ($state -isnot [int] -or $state -notin @(10, 11, 12, 20)) {exit 22}
    if ($operation -eq 'query' -or $state -eq 20) {exit $state}
    if ($operation -eq 'remove') {
        if ($state -ne 11) {exit 20}
        $folder.DeleteTask($name, 0)
        exit (Get-LoginRegistration)
    }
    if ($state -eq 11) {exit 11}
    # The native installer has already verified the full protected bundle.
    $work = [IO.Path]::GetDirectoryName($target)
    if (![IO.File]::Exists($target)) {exit 22}
    foreach ($part in @($root, $work, $target)) {
        if ([IO.File]::GetAttributes($part) -band [IO.FileAttributes]::ReparsePoint) {exit 22}
    }
    $definition = $service.NewTask(0)
    $definition.RegistrationInfo.Source = $marker
    $definition.RegistrationInfo.Description = 'WirePilot - start at sign-in'
    $definition.Principal.UserId = $sid
    $definition.Principal.LogonType = 3
    $definition.Principal.RunLevel = 1
    $settings = $definition.Settings
    $settings.Enabled = $true
    $settings.Hidden = $false
    $settings.AllowDemandStart = $false
    $settings.DisallowStartIfOnBatteries = $false
    $settings.StopIfGoingOnBatteries = $false
    $settings.RunOnlyIfIdle = $false
    $settings.RunOnlyIfNetworkAvailable = $false
    $settings.ExecutionTimeLimit = 'PT0S'
    $settings.MultipleInstances = 2
    $trigger = $definition.Triggers.Create(9)
    $trigger.UserId = $sid
    $trigger.Enabled = $true
    # Interactive logon can precede the Explorer shell and WebView2 desktop.
    $trigger.Delay = 'PT10S'
    $trigger.ExecutionTimeLimit = 'PT0S'
    $action = $definition.Actions.Create(0)
    $action.Path = $target
    $action.WorkingDirectory = $work
    # TASK_CREATE or TASK_UPDATE, never CREATE_OR_UPDATE. Suppress principal
    # ACE insertion and registration triggers. SYSTEM and Administrators
    # own management, the interactive SID gets file-read rights only.
    $flags = if ($state -eq 10) {0x32} else {0x34}
    $sddl = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;' + $sid + ')'
    $null = $folder.RegisterTaskDefinition($name, $definition, $flags, $sid, $null, 3, $sddl)
    exit (Get-LoginRegistration)
} catch {exit 22}
