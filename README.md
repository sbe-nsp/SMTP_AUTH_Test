# SMTP AUTH Test

PowerShell-Skript zum Testen der SMTP-Authentifizierung über STARTTLS. Es versucht `AUTH LOGIN` und bei Ablehnung `AUTH PLAIN`.

## Verwendung

```powershell
$password = Read-Host "Passwort" -AsSecureString
.\test-auth.ps1 -Server smtp.example.com -Port 25 -Username benutzer -Password $password
```

Der Standardport ist 25; das Verbindungstimeout kann mit `-TimeoutSeconds` angepasst werden.

**Sicherheit:** Das Skript akzeptiert auch ungültige TLS-Zertifikate und gibt Authentifizierungsdaten Base64-kodiert aus. Die Ausgabe daher vertraulich behandeln und das Skript nur in einer vertrauenswürdigen Testumgebung verwenden.

## Lizenz

[Apache License 2.0](LICENSE)
