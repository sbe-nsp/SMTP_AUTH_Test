if ($PSVersionTable.PSVersion.Major -lt 7) {
    throw 'Die Tests muessen mit PowerShell 7 gestartet werden.'
}
$ErrorActionPreference = 'Stop'

$serverCode = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

public sealed class TestSmtpServer {
    private readonly TcpListener listener;
    private readonly X509Certificate2 certificate;
    private readonly bool rejectAuth;
    private readonly bool rejectRecipient;
    public readonly List<string> Commands = new List<string>();
    public readonly List<string> Message = new List<string>();
    public Task Completion;
    public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }

    public TestSmtpServer(X509Certificate2 cert, bool authFailure, bool recipientFailure) {
        certificate = cert;
        rejectAuth = authFailure;
        rejectRecipient = recipientFailure;
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
    }

    private static void Expect(string actual, string expected) {
        if (actual != expected) throw new Exception("Expected " + expected + ", got " + actual);
    }

    public void Start() {
        Completion = Task.Run(() => {
            try {
                using (var client = listener.AcceptTcpClient()) {
                    client.ReceiveTimeout = 15000;
                    client.SendTimeout = 15000;
                    var stream = client.GetStream();
                    var reader = new StreamReader(stream);
                    var writer = new StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
                    writer.WriteLine("220 test");
                    Expect(reader.ReadLine(), "EHLO probe.local");
                    writer.WriteLine("250 STARTTLS");
                    Expect(reader.ReadLine(), "STARTTLS");
                    writer.WriteLine("220 ready");
                    using (var ssl = new SslStream(stream, false)) {
                        ssl.AuthenticateAsServer(certificate, false, SslProtocols.Tls12, false);
                        reader = new StreamReader(ssl);
                        writer = new StreamWriter(ssl) { AutoFlush = true, NewLine = "\r\n" };
                        Expect(reader.ReadLine(), "EHLO probe.local");
                        writer.WriteLine("250 AUTH LOGIN");
                        Expect(reader.ReadLine(), "AUTH LOGIN");
                        writer.WriteLine("334 username");
                        Expect(reader.ReadLine(), Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("test")));
                        writer.WriteLine("334 password");
                        Expect(reader.ReadLine(), Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("test-password")));
                        writer.WriteLine(rejectAuth ? "535 authentication failed" : "235 authenticated");

                        string line;
                        while ((line = reader.ReadLine()) != null) {
                            Commands.Add(line);
                            if (line == "QUIT") { writer.WriteLine("221 bye"); break; }
                            if (line.StartsWith("MAIL FROM:")) writer.WriteLine("250 sender accepted");
                            else if (line.StartsWith("RCPT TO:")) {
                                writer.WriteLine(rejectRecipient ? "550 recipient rejected" : "250 recipient accepted");
                            }
                            else if (line == "DATA") {
                                writer.WriteLine("354 send message");
                                while ((line = reader.ReadLine()) != null && line != ".") Message.Add(line);
                                if (line == null) throw new Exception("Message terminated early");
                                writer.WriteLine("250 message accepted");
                            }
                            else throw new Exception("Unexpected command: " + line);
                        }
                    }
                }
            }
            finally { listener.Stop(); }
        });
    }
}
'@
Add-Type -TypeDefinition $serverCode

function Assert($Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('smtp-auth-tests-' + [Guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $temp)
$script = Join-Path $temp 'SMTP_AUTH_Test.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\SMTP_AUTH_Test.ps1') -Destination $script
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
$request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=localhost', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$original = $request.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-1), [DateTimeOffset]::Now.AddDays(1))
$pfx = $original.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'test')
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $pfx, 'test', [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)

try {
    foreach ($exe in @('powershell.exe', 'pwsh')) {
        foreach ($case in @('auth-only', 'default-subject', 'custom-subject', 'auth-rejected', 'recipient-rejected')) {
            $server = [TestSmtpServer]::new($cert, ($case -eq 'auth-rejected'), ($case -eq 'recipient-rejected'))
            $server.Start()
            $arguments = @('-NoProfile', '-NonInteractive', '-File', $script, '-Server', '127.0.0.1',
                '-Port', $server.Port.ToString(), '-Username', 'test', '-Password', 'test-password')
            if ($case -in @('default-subject', 'custom-subject', 'recipient-rejected')) {
                $arguments += @('-SendMail', '-From', 'sender@example.com', '-To', 'recipient@example.com')
            }
            $subject = ('Sehr langer Betreff mit Umlauten: äöü ' * 4) + '😀'
            if ($case -eq 'custom-subject') { $arguments += @('-Subject', $subject) }
            $output = @(& $exe @arguments 2>&1)
            $exitCode = $LASTEXITCODE
            Assert ($server.Completion.Wait(15000)) "$exe / $case : Server-Timeout"
            $expected = switch ($case) { 'auth-rejected' { 1 } 'recipient-rejected' { 2 } default { 0 } }
            Assert ($exitCode -eq $expected) "$exe / $case : Exitcode $exitCode statt $expected"
            $text = ($output | ForEach-Object { "$_" }) -join "`n"
            $logPath = (($output | Where-Object { "$_" -match '^Logdatei: ' } | Select-Object -First 1) -replace '^Logdatei: ', '')
            Assert (Test-Path -LiteralPath $logPath) "$exe / $case : Logdatei fehlt"
            $log = Get-Content -LiteralPath $logPath -Raw
            $encodedPassword = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('test-password'))
            Assert (-not $text.Contains($encodedPassword) -and -not $log.Contains($encodedPassword) -and -not $log.Contains('test-password')) "$exe / $case : Passwort im Log"

            if ($case -in @('auth-only', 'auth-rejected')) {
                Assert ($server.Commands.Count -eq 1 -and $server.Commands[0] -eq 'QUIT') "$exe / $case : Unerwarteter Mailversand"
            }
            if ($case -in @('default-subject', 'custom-subject')) {
                Assert ($server.Commands[0] -eq 'MAIL FROM:<sender@example.com>') "$exe / $case : Falscher Sender"
                Assert ($server.Commands[1] -eq 'RCPT TO:<recipient@example.com>') "$exe / $case : Falscher Empfaenger"
                Assert ($server.Message.Contains('From: sender@example.com') -and $server.Message.Contains('To: recipient@example.com')) "$exe / $case : Falsche Mail-Header"
                $subjectLines = @($server.Message | Where-Object { $_ -match '^(Subject: | )=\?UTF-8\?B\?' })
                $decoded = foreach ($line in $subjectLines) {
                    $encoded = $line -replace '^Subject: |^ ', '' -replace '^=\?UTF-8\?B\?', '' -replace '\?=$', ''
                    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
                }
                $actualSubject = $decoded -join ''
                if ($case -eq 'default-subject') {
                    Assert ($actualSubject -match '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) SMTP AUTH Test$') "$exe : Falscher Standardbetreff"
                    $timestamp = $Matches[1]
                }
                else {
                    Assert ($actualSubject -ceq $subject) "$exe : Falscher individueller Betreff"
                    $body = $server.Message | Where-Object { $_ -match '^SMTP AUTH TEST: ' }
                    Assert ($body -match '^SMTP AUTH TEST: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})$') "$exe : Falscher Mailtext"
                    $timestamp = $Matches[1]
                }
                Assert ($server.Message.Contains("SMTP AUTH TEST: $timestamp")) "$exe / $case : Falscher Mailtext"
            }
            if ($case -eq 'recipient-rejected') {
                Assert (-not $server.Commands.Contains('DATA')) "$exe : DATA trotz abgelehntem Empfaenger"
            }
            Write-Host "[OK] $exe / $case"
        }
    }

    $output = @(& pwsh -NoProfile -NonInteractive -File $script -Server 127.0.0.1 -Username test -Password test-password -SendMail -From sender@example.com 2>&1)
    Assert ($LASTEXITCODE -eq 2 -and ($output -join "`n") -match '-To') 'Fehlender Empfaenger muss vor dem Verbindungsaufbau abgelehnt werden'
    $output = @(& pwsh -NoProfile -NonInteractive -File $script -Server 127.0.0.1 -Username test -Password test-password -SendMail -From sender@example.com -To recipient@example.com -Subject "Test`r`nBcc: other@example.com" 2>&1)
    Assert ($LASTEXITCODE -eq 2 -and ($output -join "`n") -match 'Zeilenumbrueche') 'Zeilenumbrueche im Betreff muessen abgelehnt werden'

    for ($i = 0; $i -lt 12; $i++) {
        $output = @(& pwsh -NoProfile -NonInteractive -File $script -Server 127.0.0.1 -Username test -Password test-password -SendMail 2>&1)
        Assert ($LASTEXITCODE -eq 2) 'Fehlender Absender muss Exitcode 2 liefern'
        Assert (($output -join "`n") -match '-From') 'Hinweis auf fehlenden Absender fehlt'
    }
    $logs = @(Get-ChildItem -LiteralPath (Join-Path $temp 'logs') -Filter 'smtp-auth-*.log' -File)
    Assert ($logs.Count -eq 10) "Logrotation: $($logs.Count) statt 10 Dateien"
    Write-Host '[OK] Logrotation und Parameterpruefung'
}
finally {
    $cert.Dispose()
    $original.Dispose()
    $rsa.Dispose()
    [IO.Directory]::Delete($temp, $true)
}
