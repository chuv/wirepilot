# Windows builds the gateway chain (including missing intermediates) before
# GnuTLS performs its own verification. No HTTP, client credentials or roots.
$ErrorActionPreference = 'Stop'
$server = [Console]::ReadLine()
$tcp = [Net.Sockets.TcpClient]::new()
try {
    $tcp.Connect($server,443)
    $stream = [Net.Security.SslStream]::new($tcp.GetStream(),$false)
    try {
        $empty = [Security.Cryptography.X509Certificates.X509CertificateCollection]::new()
        $stream.AuthenticateAsClient($server,$empty,[Security.Authentication.SslProtocols]::None,$true)
    } catch { exit 2 }
    finally { $stream.Dispose() }
} catch { exit 1 }
finally { $tcp.Dispose() }
exit 0
