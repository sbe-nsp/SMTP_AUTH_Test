<#
.SYNOPSIS
    Testet SMTP-Authentication (AUTH LOGIN, Fallback AUTH PLAIN) innerhalb eines
    TLS-Kanals (STARTTLS) auf Port 25.

.EXAMPLE
    $pw = Read-Host -Prompt "Passwort" -AsSecureString
    .\SMTP_AUTH_Test.ps1 -Server 127.0.0.1 -Username test -Password $pw

.EXAMPLE
    .\SMTP_AUTH_Test.ps1 -Server 127.0.0.1 -Username test -Password $pw -SendMail -From sender@example.com -To empfaenger@example.com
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

    [int]$TimeoutSeconds = 15,

    [switch]$SendMail,

    [string]$To,

    [string]$Subject
)

$logWriter = $null

function Write-Log([string]$Message, [System.ConsoleColor]$Color = 'Gray') {
    if ($logWriter) {
        $logWriter.WriteLine($Message)
        $logWriter.Flush()
    }
    Write-Host $Message -ForegroundColor $Color
}

function Start-Log {
    $logDir = Join-Path $PSScriptRoot 'logs'
    [void](New-Item -ItemType Directory -Path $logDir -Force -ErrorAction Stop)

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($logDir.ToUpperInvariant()))).Replace('-', '')
    }
    finally { $sha.Dispose() }

    $mutex = [System.Threading.Mutex]::new($false, "SMTP_AUTH_Test_$hash")
    $locked = $false
    try {
        try { $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(15)) }
        catch [System.Threading.AbandonedMutexException] { $locked = $true }
        if (-not $locked) { throw "Timeout beim Zugriff auf das Logverzeichnis." }

        $name = 'smtp-auth-{0:yyyyMMdd-HHmmssfff}-{1}.log' -f [DateTime]::Now, [Guid]::NewGuid().ToString('N')
        $path = Join-Path $logDir $name
        $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
        $file = [System.IO.FileStream]::new($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, $share)
        $script:logWriter = [System.IO.StreamWriter]::new($file, [System.Text.UTF8Encoding]::new($false))

        Get-ChildItem -LiteralPath $logDir -Filter 'smtp-auth-*.log' -File -ErrorAction Stop |
            Where-Object { $_.Name -ne $name } |
            Sort-Object Name -Descending |
            Select-Object -Skip 9 |
            Remove-Item -ErrorAction Stop
    }
    finally {
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
    Write-Log "Logdatei: $path"
}

function Get-PlainText([object]$Value) {
    if ($Value -is [System.Security.SecureString]) {
        $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        try  { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    }
    return [string]$Value
}

function Get-MailAddress([string]$Value, [string]$ParameterName) {
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '[\r\n]') {
        throw "Ein gueltiger Parameter -$ParameterName ist fuer -SendMail erforderlich."
    }
    try { $address = [System.Net.Mail.MailAddress]::new($Value).Address }
    catch { throw "Ungueltige E-Mail-Adresse in -${ParameterName}: $Value" }
    if ($address -match '[^\x21-\x7e]|[<>]') {
        throw "Die E-Mail-Adresse in -$ParameterName muss aus ASCII-Zeichen bestehen."
    }
    return $address
}

function Get-SubjectWords([string]$Value) {
    $part = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $character = [string]$Value[$i]
        if ([char]::IsHighSurrogate($Value[$i]) -and $i + 1 -lt $Value.Length -and [char]::IsLowSurrogate($Value[$i + 1])) {
            $i++
            $character += $Value[$i]
        }
        if ([Text.Encoding]::UTF8.GetByteCount($part.ToString() + $character) -gt 42) {
            '=?UTF-8?B?' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($part.ToString())) + '?='
            [void]$part.Clear()
        }
        [void]$part.Append($character)
    }
    if ($part.Length -gt 0) {
        '=?UTF-8?B?' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($part.ToString())) + '?='
    }
}

# Liest eine SMTP-Antwort (auch mehrzeilig) und gibt den Code zurueck.
function Read-SmtpResponse([System.IO.StreamReader]$reader) {
    $last = $null
    while ($true) {
        $line = $reader.ReadLine()
        if ($null -eq $line) { throw "Verbindung vom Server geschlossen (keine Antwort)." }
        Write-Log "    <- $line"
        $last = $line
        if ($line -match '^\d{3} ') { break }   # "NNN " = letztes Zeilenende, "NNN-" = mehr
    }
    return [int]($last -replace '[^0-9].*$','')
}

$tcp = $null; $ssl = $null
try {
    Start-Log
    $plainPassword = Get-PlainText $Password
    if ($SendMail) {
        if (-not $PSBoundParameters.ContainsKey('From')) {
            throw "Der Parameter -From ist fuer -SendMail erforderlich."
        }
        $fromAddress = Get-MailAddress $From 'From'
        $toAddress = Get-MailAddress $To 'To'
        if ($Subject -match '[\r\n]') { throw "Der Betreff darf keine Zeilenumbrueche enthalten." }
    }
    elseif ($PSBoundParameters.ContainsKey('From') -or $PSBoundParameters.ContainsKey('To') -or $PSBoundParameters.ContainsKey('Subject')) {
        Write-Log "Hinweis: -From, -To und -Subject werden nur mit -SendMail verwendet." Yellow
    }
    Write-Log "Verbinde mit ${Server}:$Port ..." Cyan

    $tcp = New-Object System.Net.Sockets.TcpClient
    $async = $tcp.ConnectAsync($Server, $Port)
    if (-not $async.Wait([TimeSpan]::FromSeconds($TimeoutSeconds))) { throw "Timeout bei der TCP-Verbindung zu ${Server}:$Port" }
    if (-not $tcp.Connected) { throw "TCP-Verbindung fehlgeschlagen." }

    $stream = $tcp.GetStream()
    $stream.ReadTimeout = $TimeoutSeconds * 1000
    $reader = New-Object System.IO.StreamReader($stream)
    $writer = New-Object System.IO.StreamWriter($stream)
    $writer.AutoFlush = $true
    $writer.NewLine = "`r`n"

    function Send-Line([System.IO.StreamWriter]$w, [string]$s, [switch]$Sensitive) {
        if ($Sensitive) { Write-Log "    -> [VERBORGEN]" }
        else { Write-Log "    -> $s" }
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
    $callback = [System.Net.Security.RemoteCertificateValidationCallback]{
        param($sender, $certificate, $chain, $errors) return $true
    }
    $ssl = [System.Net.Security.SslStream]::new($stream, $false, $callback)
    $sslProtocols = [System.Security.Authentication.SslProtocols]::Tls12
    if ([Enum]::IsDefined([System.Security.Authentication.SslProtocols], 'Tls13')) {
        $sslProtocols = $sslProtocols -bor [System.Security.Authentication.SslProtocols]::Tls13
    }
    $ssl.AuthenticateAsClient($Server, $null, $sslProtocols, $false)
    if (-not $ssl.IsEncrypted) { throw "TLS-Handshake fehlgeschlagen." }
    Write-Log "TLS aktiv (Protokoll: $($ssl.SslProtocol))" Cyan

    # 4) Neue Reader/Writer auf dem TLS-Stream!
    $reader = New-Object System.IO.StreamReader($ssl)
    $writer = New-Object System.IO.StreamWriter($ssl)
    $writer.AutoFlush = $true
    $writer.NewLine = "`r`n"

    # 5) EHLO (nach TLS) - hier zeigt der Server die AUTH-Mechanismen an
    Send-Line $writer "EHLO probe.local"
    if ((Read-SmtpResponse $reader) -ne 250) { throw "EHLO nach TLS fehlgeschlagen." }

    # 6) AUTH LOGIN, Fallback auf AUTH PLAIN
    Send-Line $writer "AUTH LOGIN"
    $code = Read-SmtpResponse $reader

    if ($code -eq 334) {
        $b64User = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Username))
        Send-Line $writer $b64User -Sensitive
        if ((Read-SmtpResponse $reader) -ne 334) { throw "Username-Schritt abgelehnt." }
        $b64Pass = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plainPassword))
        Send-Line $writer $b64Pass -Sensitive
        $code = Read-SmtpResponse $reader
    }
    elseif ($code -ge 500) {
        # LOGIN wird abgelehnt (z.B. 538) -> AUTH PLAIN versuchen
        Write-Log "AUTH LOGIN abgelehnt, versuche AUTH PLAIN ..." Yellow
        $plain = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("`0${Username}`0$plainPassword"))
        Send-Line $writer "AUTH PLAIN $plain" -Sensitive
        $code = Read-SmtpResponse $reader
    }
    else {
        throw "AUTH LOGIN nicht verstanden: Code $code"
    }

    if ($code -eq 235) {
        Write-Log "[OK] SMTP-Auth erfolgreich (235) auf ${Server}:$Port im TLS-Kanal." Green

        if ($SendMail) {
            $now = [DateTimeOffset]::Now
            $timestamp = $now.ToString('yyyy-MM-dd HH:mm:ss')
            if ([string]::IsNullOrWhiteSpace($Subject)) { $Subject = "$timestamp SMTP AUTH Test" }
            $dateHeader = $now.ToString('ddd, dd MMM yyyy HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + ' ' + $now.ToString('zzz').Replace(':', '')

            Send-Line $writer "MAIL FROM:<$fromAddress>"
            if ((Read-SmtpResponse $reader) -ne 250) { throw "MAIL FROM wurde abgelehnt." }
            Send-Line $writer "RCPT TO:<$toAddress>"
            $recipientCode = Read-SmtpResponse $reader
            if ($recipientCode -notin @(250, 251, 252)) { throw "RCPT TO wurde abgelehnt." }
            Send-Line $writer "DATA"
            if ((Read-SmtpResponse $reader) -ne 354) { throw "DATA wurde abgelehnt." }

            Send-Line $writer "From: $fromAddress"
            Send-Line $writer "To: $toAddress"
            Send-Line $writer "Date: $dateHeader"
            $first = $true
            foreach ($word in (Get-SubjectWords $Subject)) {
                if ($first) { Send-Line $writer "Subject: $word"; $first = $false }
                else { Send-Line $writer " $word" }
            }
            Send-Line $writer "MIME-Version: 1.0"
            Send-Line $writer "Content-Type: text/plain; charset=utf-8"
            Send-Line $writer "Content-Transfer-Encoding: 7bit"
            Send-Line $writer ""
            Send-Line $writer "SMTP AUTH TEST: $timestamp"
            Send-Line $writer "."
            if ((Read-SmtpResponse $reader) -ne 250) { throw "Die Testmail wurde nicht angenommen." }
            Write-Log "[OK] Testmail an $toAddress wurde angenommen." Green
        }
        Send-Line $writer "QUIT"
        [void](Read-SmtpResponse $reader)
        exit 0
    }
    else {
        Send-Line $writer "QUIT"
        [void](Read-SmtpResponse $reader)
        Write-Log "[FAIL] SMTP-Auth fehlgeschlagen: Code $code (535 = falsche Zugangsdaten)." Red
        exit 1
    }
}
catch {
    $message = "[ERROR] $($_.Exception.Message)"
    try {
        Write-Log $message Red
        if ($_.InvocationInfo) { Write-Log "  Zeile: $($_.InvocationInfo.ScriptLineNumber)" }
    }
    catch { Write-Host "$message (Logfehler: $($_.Exception.Message))" -ForegroundColor Red }
    exit 2
}
finally {
    if ($ssl) { try { $ssl.Close() } catch {} }
    if ($tcp) { try { $tcp.Close() } catch {} }
    if ($logWriter) { $logWriter.Dispose() }
}
