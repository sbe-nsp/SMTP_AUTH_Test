# SMTP AUTH Test

PowerShell-Skript zum Testen der SMTP-Authentifizierung über STARTTLS. Es versucht `AUTH LOGIN` und bei Ablehnung `AUTH PLAIN`.

## Verwendung

```powershell
$password = Read-Host "Passwort" -AsSecureString
.\SMTP_AUTH_Test.ps1 -Server smtp.example.com -Port 25 -Username benutzer -Password $password
```

Der Standardport ist 25; das Verbindungstimeout kann mit `-TimeoutSeconds` angepasst werden.

### Testmail senden

```powershell
.\SMTP_AUTH_Test.ps1 -Server smtp.example.com -Username benutzer -Password $password `
    -SendMail -From sender@example.com -To empfaenger@example.com -Subject "Mein Test"
```

`-SendMail` versendet nach erfolgreicher Authentifizierung eine Testmail. Dafür sind `-From` und `-To` erforderlich. Ohne `-Subject` lautet der Betreff `yyyy-MM-dd HH:mm:ss SMTP AUTH Test`; der Text lautet `SMTP AUTH TEST: yyyy-MM-dd HH:mm:ss`. Ohne `-SendMail` wird keine E-Mail versendet.

Jeder Lauf schreibt eine Logdatei in den Unterordner `logs` neben dem Skript. Es bleiben maximal zehn vom Skript erzeugte Logs erhalten; ältere werden gelöscht. Die Logs können E-Mail-Adressen und Serverantworten enthalten und werden nicht in Git aufgenommen.

Die Exitcodes sind `0` bei erfolgreicher Authentifizierung und gegebenenfalls angenommenem Versand, `1` bei abgelehnter Authentifizierung und `2` bei anderen Fehlern einschließlich abgelehntem Versand.

Die automatisierten Tests können mit PowerShell 7 über `pwsh -File .\tests\test-smtp.ps1` ausgeführt werden. Sie testen das Skript mit Windows PowerShell und PowerShell 7 gegen einen lokalen Testserver.

**Sicherheit:** Das Skript akzeptiert ausdrücklich auch nicht prüfbare oder ungültige TLS-Zertifikate. Dadurch ist die Verbindung nicht gegen Man-in-the-Middle-Angriffe geschützt; das Skript nur in einer vertrauenswürdigen Testumgebung verwenden. Zugangsdaten werden bei der Ausgabe der SMTP-Befehle verborgen.

## Lizenz

[Apache License 2.0](LICENSE)
