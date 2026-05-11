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
   - **HTML exportieren**
   - **HTML öffnen**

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
- Datto Gesundheitsstatus über Dienste, Prozesse, Signaturen und Dateizeitpunkte
- Windows Defender Status
- Windows Defender Fund- und Manipulationsereignisse der letzten 14 Tage
- Windows Schutzfunktionen wie UAC, SmartScreen, PowerShell Script Block Logging, Controlled Folder Access, PUA Protection und Tamper Protection
- Windows Firewall Status
- Windows Update Status
- Lokale Administratoren
- Lokale Benutzerkonten
- RDP Status
- SMB Freigaben
- Offene Listening Ports
- Aktive externe TCP-Verbindungen mit Prozesszuordnung
- Verdächtige laufende Prozesse nach Pfad, Signatur und Kommandozeile
- Signaturprüfung und SHA256-Hashes für auffällige Dienste, Autostarts und geplante Aufgaben
- Verdächtige Autostarts
- Verdächtige geplante Aufgaben
- WMI Persistenz
- Registry Persistenz über Winlogon, IFEO Debugger und AppInit_DLLs
- Kürzlich installierte Programme der letzten 30 Tage
- Browser-Erweiterungen für Chrome und Edge
- Installierte Fernwartungstools wie AnyDesk, TeamViewer, RustDesk, Chrome Remote Desktop, ScreenConnect/ConnectWise Control, Splashtop, Supremo, AeroAdmin, UltraViewer, MeshCentral, DWAgent, VNC, Radmin, Remote Utilities, Parsec, LogMeIn und GoToAssist
- DNS Server Konfiguration
- Hosts-Datei und Proxy-Konfiguration
- BitLocker Status
- Änderungs-Timeline der letzten 14 Tage
- Neue Dienstinstallationen der letzten 14 Tage
- Eventlog-Löschspuren der letzten 14 Tage
- Ransomware-Indikatoren wie Schattenkopie-/Backup-Löschbefehle und typische Notizdateien
- Neue ausführbare oder skriptfähige Dateien in typischen Risikopfaden
- Fehlgeschlagene Logins der letzten 7 Tage
- Verdächtige LOLBins Aktivität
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

## GitHub Actions Build

Der Workflow unter `.github\workflows\build-exe.yml` baut die EXE automatisch:

- bei jedem Push auf `main`
- bei Pull Requests auf `main`
- manuell über **GitHub > Actions > Build Windows EXE > Run workflow**

Die fertige EXE findest du nach einem erfolgreichen Lauf hier:

1. GitHub Repository öffnen
2. **Actions** anklicken
3. Workflow **Build Windows EXE** öffnen
4. neuesten erfolgreichen Lauf öffnen
5. unten bei **Artifacts** die Datei **BiesenbergerIT.EndpointSicherheitscheck-win-x64** herunterladen

Zusätzlich wird eine Datei `SHA256SUMS.txt` erzeugt, mit der die EXE geprüft werden kann.

Für einen dauerhaften Download als GitHub Release kann ein Versionstag erstellt werden:

```powershell
git tag v1.0.0
git push origin v1.0.0
```

GitHub erstellt dann automatisch einen Release mit EXE und SHA256-Prüfsumme.

## Hinweise zu Datto Diensten

Die Erkennung sucht nach üblichen Dienstnamen und Anzeigenamen rund um Datto RMM, Datto AV und Datto EDR. Falls ein Mandant oder eine Produktversion abweichende Dienstnamen nutzt, können die Suchmuster in `Services\EndpointSecurityScanner.cs` erweitert werden.

Für Datto AV wird zusätzlich `endpointprotection` / `Endpoint Protection Service` sowie der Pfadbestandteil `dattoav` berücksichtigt. Wenn kein klassischer Windows-Dienst sichtbar ist, aber der Endpoint-Protection-Prozess läuft, wird Datto AV als aktiv erkannt.

Wenn nur ein nicht gestarteter Secondary- oder Hilfsdienst gefunden wird, der Prozess `endpointprotection.exe` aber läuft, wird Datto AV ebenfalls als aktiv bewertet.
