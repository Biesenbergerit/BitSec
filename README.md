# BiesenbergerIT Endpoint Sicherheitscheck

Einmalige Windows Sicherheitsprüfung mit grafischer Oberfläche für einzelne Windows Clients nach der Installation von Datto RMM, Datto AV und Datto EDR.

Die Anwendung ersetzt kein Antivirus, kein EDR und kein Patchmanagement. Sie prüft ergänzend den lokalen Zustand des Systems und erstellt auf Wunsch Berichte.

## Eigenschaften

- C# mit .NET 8
- WPF Oberfläche auf Deutsch
- Branding: BiesenbergerIT
- Muss als Administrator ausgeführt werden
- Kein Dienst
- Kein Autostart
- Keine geplante Aufgabe
- Keine automatische Bereinigung
- Keine Registry-Änderungen
- Keine Netzwerkänderungen
- Keine Credential-Abfragen
- Keine Passwortspeicherung
- Keine Datenübertragung an externe Server

## Bedienung

1. Anwendung als Administrator starten.
2. Button **Prüfung starten** anklicken.
3. Ergebnisampel und Risikowert prüfen.
4. Gefundene Punkte in der Tabelle bewerten.
5. Bericht bei Bedarf exportieren:
   - **JSON exportieren**
   - **CSV exportieren**
   - **HTML Bericht exportieren**

## Bewertung

Der Risikowert liegt zwischen 0 und 100.

- 0 bis 30: OK
- 31 bis 60: Warnung
- 61 bis 100: Kritisch

Jeder Fund enthält:

- Bereich
- Beschreibung
- Schweregrad
- Empfehlung
- Details

## Prüfungen

- Datto RMM Dienst vorhanden und gestartet
- Datto AV Dienst vorhanden und gestartet
- Datto EDR Dienst vorhanden und gestartet
- Windows Defender Status
- Windows Defender Fund- und Manipulationsereignisse der letzten 14 Tage
- Windows Firewall Status
- Windows Update Status
- Lokale Administratoren
- Lokale Benutzerkonten
- RDP Status
- SMB Freigaben
- Offene Listening Ports
- Aktive externe TCP-Verbindungen mit Prozesszuordnung
- Verdächtige laufende Prozesse nach Pfad, Signatur und Kommandozeile
- Verdächtige Autostarts
- Verdächtige geplante Aufgaben
- WMI Persistenz
- Registry Persistenz über Winlogon, IFEO Debugger und AppInit_DLLs
- Installierte Fernwartungstools wie AnyDesk, TeamViewer, RustDesk, Chrome Remote Desktop und ScreenConnect/ConnectWise Control
- DNS Server Konfiguration
- Hosts-Datei und Proxy-Konfiguration
- BitLocker Status
- Neue Dienstinstallationen der letzten 14 Tage
- Ransomware-Indikatoren wie Schattenkopie-/Backup-Löschbefehle und typische Notizdateien
- Fehlgeschlagene Logins der letzten 7 Tage
- Verdächtige PowerShell Ereignisse der letzten 7 Tage

## Berichte

Standardordner:

```text
C:\ProgramData\BiesenbergerIT\EndpointSicherheitscheck
```

Exportdateien:

```text
report.json
report.csv
report.html
```

## Build

Voraussetzung:

- .NET 8 SDK oder neuer mit Windows Desktop Unterstützung

Debug-Build:

```powershell
dotnet build
```

Fertige Einzel-EXE für Windows x64 erstellen:

```powershell
powershell -ExecutionPolicy Bypass -File .\publish.ps1
```

Die fertige EXE liegt danach unter:

```text
dist\BiesenbergerIT.EndpointSicherheitscheck.exe
```

Der Build ist self-contained. Auf dem Zielclient muss daher keine separate .NET Runtime installiert sein.

## Hinweise zu Datto Diensten

Die Erkennung sucht nach üblichen Dienstnamen und Anzeigenamen rund um Datto RMM, Datto AV und Datto EDR. Falls ein Mandant oder eine Produktversion abweichende Dienstnamen nutzt, können die Suchmuster in `Services\EndpointSecurityScanner.cs` erweitert werden.

Für Datto AV wird zusätzlich `endpointprotection` / `Endpoint Protection Service` sowie der Pfadbestandteil `dattoav` berücksichtigt. Wenn kein klassischer Windows-Dienst sichtbar ist, aber der Endpoint-Protection-Prozess läuft, wird Datto AV als aktiv erkannt.

Wenn nur ein nicht gestarteter Secondary- oder Hilfsdienst gefunden wird, der Prozess `endpointprotection.exe` aber läuft, wird Datto AV ebenfalls als aktiv bewertet.
