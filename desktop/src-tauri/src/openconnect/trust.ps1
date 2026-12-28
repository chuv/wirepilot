# Windows builds the gateway chain (including missing intermediates) before
# GnuTLS performs its own verification. No HTTP, client credentials or roots.
$ErrorActionPreference = 'Stop'

# The synchronous callback only records flags. Preserve SslStream's default
# decision, including errors we do not have a more specific label for.
$trust = @{ policy = 0; flags = 0 }
$validate = [Net.Security.RemoteCertificateValidationCallback]{
    param($sender, $certificate, $chain, $errors)
    if ($errors -ne [Net.Security.SslPolicyErrors]::None) {
        $trust.policy = [int]$errors
        if ($null -ne $chain) {
            foreach ($item in $chain.ChainStatus) {
                $trust.flags = $trust.flags -bor [int]$item.Status
            }
        }
    }
    return ($errors -eq [Net.Security.SslPolicyErrors]::None)
}

# Only the process exit code crosses the boundary. Never return exception
# text, a peer name, a certificate or a URL. See probe_result in process.rs.
function Get-ProbeFailure([Exception]$failure, [bool]$tls) {
    if ($trust.policy) {
        $status = [Security.Cryptography.X509Certificates.X509ChainStatusFlags]
        if ($trust.flags -band $status::Revoked) { return 10 }
        if ($trust.policy -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) { return 11 }
        if ($trust.flags -band ($status::NotTimeValid -bor $status::NotTimeNested)) { return 12 }
        $unavailable = $status::RevocationStatusUnknown -bor $status::OfflineRevocation
        if ($trust.flags -band (-bnot [int]$unavailable)) { return 13 }
        if ($trust.flags -band $unavailable) { return 14 }
        return 15
    }
    $cause = $failure.GetBaseException()
    if ($cause -is [ComponentModel.Win32Exception]) {
        $code = $cause.NativeErrorCode
        if ($code -ge 10000 -and $code -lt 12000) { return $code }
        if ($tls -and $code -lt 0) { return $code }
    }
    if ($cause -is [TimeoutException]) { return 4 }
    if ($cause -is [IO.EndOfStreamException]) { return 5 }
    if (-not $tls) { return 2 }
    if ($cause.HResult -lt 0) { return $cause.HResult }
    return 3
}

$server = [Console]::ReadLine()
$tcp = [Net.Sockets.TcpClient]::new()
$tls = $false
try {
    $tcp.Connect($server,443)
    $tls = $true
    $stream = [Net.Security.SslStream]::new($tcp.GetStream(),$false,$validate)
    try {
        $empty = [Security.Cryptography.X509Certificates.X509CertificateCollection]::new()
        $stream.AuthenticateAsClient($server,$empty,[Security.Authentication.SslProtocols]::None,$true)
        if (-not $stream.IsAuthenticated -or $trust.policy) { exit 15 }
    } finally { $stream.Dispose() }
} catch {
    $result = Get-ProbeFailure $_.Exception $tls
    if ($result -is [int] -and $result -ne 0) { exit $result }
    exit 1
} finally { $tcp.Dispose() }
exit 0
