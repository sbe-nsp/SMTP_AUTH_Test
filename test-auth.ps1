<#
.SYNOPSIS
    Testet SMTP-Authentication (AUTH LOGIN, Fallback AUTH PLAIN) innerhalb eines
    TLS-Kanals (STARTTLS) auf Port 25.

.EXAMPLE
    .\test-auth.ps1 -Server 127.0.0.1 -Port 25 -Username test -Password 'geheim' -From sina.smime@intern.loc

.EXAMPLE
    $pw = Read-Host -Prompt "Passwort" -AsSecureString
    .\test-auth.ps1 -Server 127.0.0.1 -Username test -Password $pw
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Server,

    [int]$Port = 25,

    [Parameter(Mandatory = $true)]
    [string]$Username,

    [Parameter(Mandatory = $true)]
    [object]$Password,          # string oder SecureString

    [string]$From = "probe@localhost",

    [int]$TimeoutSeconds = 15
)

function Get-PlainText([object]$Value) {
    if ($Value -is [System.Security.SecureString]) {
        $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        try  { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    }
    return [string]$Value
}
$plainPassword = Get-PlainText $Password

# Liest eine SMTP-Antwort (auch mehrzeilig) und gibt den Code zurueck.
function Read-SmtpResponse([System.IO.StreamReader]$reader) {
    $last = $null
    while ($true) {
        $line = $reader.ReadLine()
        if ($null -eq $line) { throw "Verbindung vom Server geschlossen (keine Antwort)." }
        Write-Host "    <- $line"
        $last = $line
        if ($line -match '^\d{3} ') { break }   # "NNN " = letztes Zeilenende, "NNN-" = mehr
    }
    return [int]($last -replace '[^0-9].*$','')
}

$tcp = $null; $ssl = $null
try {
    Write-Host "Verbinde mit ${Server}:$Port ..." -ForegroundColor Cyan

    $tcp = New-Object System.Net.Sockets.TcpClient
    $async = $tcp.ConnectAsync($Server, $Port)
    if (-not $async.Wait([TimeSpan]::FromSeconds($TimeoutSeconds))) { throw "Timeout bei der TCP-Verbindung zu ${Server}:$Port" }
    if (-not $tcp.Connected) { throw "TCP-Verbindung fehlgeschlagen." }

    $stream = $tcp.GetStream()
    $stream.ReadTimeout = $TimeoutSeconds * 1000
    $reader = New-Object System.IO.StreamReader($stream)
    $writer = New-Object System.IO.StreamWriter($stream)
    $writer.AutoFlush = $true

    function Send-Line([System.IO.StreamWriter]$w, [string]$s) {
        Write-Host "    -> $s"
        $w.WriteLine($s)
    }

    # 1) Banner
    $banner = Read-SmtpResponse $reader
    if ($banner -ne 220) { throw "Unerwartetes Banner: Code $banner (erwartet 220)" }

    # 2) EHLO (vor TLS)
    Send-Line $writer "EHLO probe.local"
    if ((Read-SmtpResponse $reader) -ne 250) { throw "EHLO vor TLS fehlgeschlagen." }

    # 3) STARTTLS
    Send-Line $writer "STARTTLS"
    if ((Read-SmtpResponse $reader) -ne 220) {
        throw "STARTTLS nicht akzeptiert. Server bietet TLS moeglicherweise nur auf Port 587/465."
    }

    # TLS-Handshake; Callback akzeptiert jedes Zertifikat (Self-Signed OK)
    $ssl = New-Object System.Net.Security.SslStream($stream, $false)
    try { $sslProtocols = [System.Net.Security.SslProtocols]::Tls12 -bor [System.Net.Security.SslProtocols]::Tls13 }
    catch { $sslProtocols = [System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13 }
    if ($PSVersionTable.PSVersion.Major -ge 7 -and $null -ne [System.Net.Security.SslClientAuthenticationOptions]) {
        $opt = New-Object System.Net.Security.SslClientAuthenticationOptions
        $opt.TargetHost = $Server
        $opt.EnabledSslProtocols = $sslProtocols
        $opt.RemoteCertificateValidationCallback = { param($c, $cert, $chain, $err) return $true }
        $ssl.AuthenticateAsClient($opt)
    } else {
        $ssl.AuthenticateAsClient($Server, $null, { param($sender, $certificate, $chain, $errors) return $true }, $sslProtocols)
    }
    if (-not $ssl.IsEncrypted) { throw "TLS-Handshake fehlgeschlagen." }
    Write-Host "TLS aktiv (Protokoll: $($ssl.TlsProtocol))" -ForegroundColor Cyan

    # 4) Neue Reader/Writer auf dem TLS-Stream!
    $reader = New-Object System.IO.StreamReader($ssl)
    $writer = New-Object System.IO.StreamWriter($ssl)
    $writer.AutoFlush = $true

    # 5) EHLO (nach TLS) - hier zeigt der Server die AUTH-Mechanismen an
    Send-Line $writer "EHLO probe.local"
    if ((Read-SmtpResponse $reader) -ne 250) { throw "EHLO nach TLS fehlgeschlagen." }

    # 6) AUTH LOGIN, Fallback auf AUTH PLAIN
    Send-Line $writer "AUTH LOGIN"
    $code = Read-SmtpResponse $reader

    if ($code -eq 334) {
        $b64User = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Username))
        Send-Line $writer $b64User
        if ((Read-SmtpResponse $reader) -ne 334) { throw "Username-Schritt abgelehnt." }
        $b64Pass = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plainPassword))
        Send-Line $writer $b64Pass
        $code = Read-SmtpResponse $reader
    }
    elseif ($code -ge 500) {
        # LOGIN wird abgelehnt (z.B. 538) -> AUTH PLAIN versuchen
        Write-Host "AUTH LOGIN abgelehnt, versuche AUTH PLAIN ..." -ForegroundColor Yellow
        $plain = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("`0${Username}`0$plainPassword"))
        Send-Line $writer "AUTH PLAIN $plain"
        $code = Read-SmtpResponse $reader
    }
    else {
        throw "AUTH LOGIN nicht verstanden: Code $code"
    }

    Send-Line $writer "QUIT"
    [void](Read-SmtpResponse $reader)

    if ($code -eq 235) {
        Write-Host "`n[OK] SMTP-Auth erfolgreich (235) auf ${Server}:$Port im TLS-Kanal." -ForegroundColor Green
        exit 0
    }
    else {
        Write-Host "`n[FAIL] SMTP-Auth fehlgeschlagen: Code $code (535 = falsche Zugangsdaten)." -ForegroundColor Red
        exit 1
    }
}
catch {
    if($_.InvocationInfo){ Write-Host "  Zeile: $($_.InvocationInfo.ScriptLineNumber)" }; Write-Host $_.ScriptStackTrace
}
finally {
    if ($ssl) { try { $ssl.Close() } catch {} }
    if ($tcp) { try { $tcp.Close() } catch {} }
}
