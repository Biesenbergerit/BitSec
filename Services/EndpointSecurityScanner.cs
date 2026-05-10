using System.Text.Json.Serialization;
using BiesenbergerIT.EndpointSicherheitscheck.Infrastructure;
using BiesenbergerIT.EndpointSicherheitscheck.Models;

namespace BiesenbergerIT.EndpointSicherheitscheck.Services;

public sealed class EndpointSecurityScanner
{
    private readonly PowerShellRunner _powerShell = new();

    public async Task<SecurityReport> ScanAsync(IProgress<ScanProgress>? progress = null)
    {
        var report = new SecurityReport();

        await CheckDattoServicesAsync(report, progress, 5);
        await CheckDefenderAsync(report, progress, 12);
        await CheckFirewallAsync(report, progress, 18);
        await CheckWindowsUpdateAsync(report, progress, 24);
        await CheckLocalAdminsAsync(report, progress, 30);
        await CheckLocalUsersAsync(report, progress, 36);
        await CheckRdpAsync(report, progress, 42);
        await CheckSmbSharesAsync(report, progress, 48);
        await CheckListeningPortsAsync(report, progress, 54);
        await CheckAutostartsAsync(report, progress, 62);
        await CheckScheduledTasksAsync(report, progress, 70);
        await CheckRemoteToolsAsync(report, progress, 76);
        await CheckDnsAsync(report, progress, 82);
        await CheckBitLockerAsync(report, progress, 88);
        await CheckFailedLoginsAsync(report, progress, 94);
        await CheckPowerShellEventsAsync(report, progress, 98);

        CalculateRisk(report);
        progress?.Report(new ScanProgress(100, "Prüfung abgeschlossen."));
        return report;
    }

    private async Task CheckDattoServicesAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Datto-Dienste werden geprüft..."));
        var services = await _powerShell.RunJsonArrayAsync<ServiceInfo>(
            "$ProgressPreference='SilentlyContinue'; Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object Name, DisplayName, @{n='Status';e={$_.State}}, PathName | ConvertTo-Json -Depth 3 -Compress");

        AddServiceFinding(report, services, "Datto RMM Dienst", new[]
        {
            "datto rmm", "datto remote monitoring", "aem agent", "aemagent", "cagservice", "centrastage", "centra stage"
        });

        var dattoAvProcesses = await _powerShell.RunJsonArrayAsync<ProcessInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            Get-Process -ErrorAction SilentlyContinue |
            Where-Object { $_.ProcessName -match 'endpointprotection|dattoav' } |
            Select-Object ProcessName, Id, @{n='Path';e={try { $_.Path } catch { $null }}} |
            ConvertTo-Json -Depth 3 -Compress
            """);

        AddServiceOrProcessFinding(report, services, dattoAvProcesses, "Datto AV Dienst", new[]
        {
            "datto av", "datto endpoint security", "endpoint security by datto", "emsisoft", "datto antivirus",
            "endpointprotection", "endpoint protection service", "dattoav"
        }, includePath: true);

        AddServiceFinding(report, services, "Datto EDR Dienst", new[]
        {
            "datto edr", "datto endpoint detection", "infocyte", "datto detection", "datto response"
        });
    }

    private static void AddServiceFinding(SecurityReport report, IReadOnlyList<ServiceInfo> services, string area, string[] patterns, bool includePath = false)
    {
        var matches = services
            .Where(service => ContainsAny(ServiceSearchText(service, includePath), patterns))
            .DistinctBy(service => service.Name)
            .ToList();

        if (matches.Count == 0)
        {
            Add(report, area, Severity.Kritisch,
                $"{area} wurde nicht gefunden.",
                "Installation und Mandantenzuordnung prüfen. Falls der Dienst anders benannt ist, die Erkennung im Code um den Dienstnamen ergänzen.",
                "Keine passenden Dienste gefunden.");
            return;
        }

        var stopped = matches.Where(service => !IsRunning(service.Status)).ToList();
        if (stopped.Count > 0)
        {
            Add(report, area, Severity.Kritisch,
                $"{area} ist vorhanden, aber nicht gestartet.",
                "Dienststatus in Datto RMM und in der lokalen Diensteverwaltung prüfen.",
                string.Join("; ", stopped.Select(FormatService)));
            return;
        }

        Add(report, area, Severity.Ok,
            $"{area} ist vorhanden und gestartet.",
            "Keine Maßnahme erforderlich.",
            string.Join("; ", matches.Select(FormatService)));
    }

    private static void AddServiceOrProcessFinding(
        SecurityReport report,
        IReadOnlyList<ServiceInfo> services,
        IReadOnlyList<ProcessInfo> processes,
        string area,
        string[] patterns,
        bool includePath)
    {
        var matches = services
            .Where(service => ContainsAny(ServiceSearchText(service, includePath), patterns))
            .DistinctBy(service => service.Name)
            .ToList();

        var processMatches = processes
            .Where(process => ContainsAny($"{process.ProcessName} {process.Path}", patterns))
            .DistinctBy(process => process.Id)
            .ToList();

        if (matches.Count > 0)
        {
            var running = matches.Where(service => IsRunning(service.Status)).ToList();
            var stopped = matches.Where(service => !IsRunning(service.Status)).ToList();
            if (running.Count > 0)
            {
                Add(report, area, Severity.Ok,
                    $"{area} ist vorhanden und gestartet.",
                    "Keine Maßnahme erforderlich.",
                    string.Join("; ", running.Select(FormatService)));
                return;
            }

            if (processMatches.Count > 0)
            {
                Add(report, area, Severity.Ok,
                    $"{area} wurde über den laufenden Endpoint-Protection-Prozess erkannt.",
                    "Keine Maßnahme erforderlich. Nicht gestartete Secondary- oder Hilfsdienste werden nicht als kritisch bewertet, solange der Schutzprozess läuft.",
                    string.Join("; ",
                        processMatches.Select(process => $"{process.ProcessName} (PID {process.Id})")
                            .Concat(stopped.Select(service => $"nicht gestarteter Hilfseintrag: {FormatService(service)}"))));
                return;
            }

            Add(report, area, Severity.Kritisch,
                $"{area} ist vorhanden, aber nicht gestartet.",
                "Dienststatus in Datto RMM und in der lokalen Diensteverwaltung prüfen.",
                string.Join("; ", stopped.Select(FormatService)));
            return;
        }

        if (processMatches.Count > 0)
        {
            Add(report, area, Severity.Ok,
                $"{area} wurde über den laufenden Endpoint-Protection-Prozess erkannt.",
                "Keine Maßnahme erforderlich. Falls Datto künftig einen abweichenden Dienstnamen nutzt, die Erkennung entsprechend ergänzen.",
                string.Join("; ", processMatches.Select(process => $"{process.ProcessName} (PID {process.Id})")));
            return;
        }

        Add(report, area, Severity.Kritisch,
            $"{area} wurde nicht gefunden.",
            "Installation und Mandantenzuordnung prüfen. Falls der Dienst anders benannt ist, die Erkennung im Code um den Dienstnamen ergänzen.",
            "Keine passenden Dienste oder Endpoint-Protection-Prozesse gefunden.");
    }

    private async Task CheckDefenderAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Windows Defender Status wird geprüft..."));
        var defender = await _powerShell.RunJsonObjectAsync<DefenderInfo>(
            "$ProgressPreference='SilentlyContinue'; if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, AntispywareEnabled, RealTimeProtectionEnabled, NISEnabled, AMRunningMode, AntivirusSignatureAge, QuickScanAge, FullScanAge | ConvertTo-Json -Depth 3 -Compress }");

        if (defender is null)
        {
            Add(report, "Windows Defender", Severity.Warnung,
                "Windows Defender Status konnte nicht ausgelesen werden.",
                "Prüfen, ob die Microsoft Defender PowerShell-Komponenten verfügbar sind oder durch eine Drittanbieter-Schutzlösung deaktiviert wurden.",
                "Get-MpComputerStatus lieferte kein Ergebnis.");
            return;
        }

        if (defender.AMServiceEnabled != true)
        {
            Add(report, "Windows Defender", Severity.Warnung,
                "Der Defender-Dienst ist nicht aktiv.",
                "Bei Einsatz von Datto AV prüfen, ob Defender bewusst im passiven Modus läuft. Andernfalls Defender oder AV-Schutz wieder aktivieren.",
                $"Modus: {defender.AMRunningMode}, Signaturalter: {defender.AntivirusSignatureAge}");
            return;
        }

        if (defender.RealTimeProtectionEnabled != true)
        {
            Add(report, "Windows Defender", Severity.Warnung,
                "Der Defender-Echtzeitschutz ist nicht aktiv.",
                "Bei Drittanbieter-AV Status gegenprüfen. Ohne Ersatzschutz Echtzeitschutz aktivieren.",
                $"Modus: {defender.AMRunningMode}, AntivirusEnabled: {defender.AntivirusEnabled}");
            return;
        }

        var signatureSeverity = defender.AntivirusSignatureAge > 7 ? Severity.Warnung : Severity.Ok;
        Add(report, "Windows Defender", signatureSeverity,
            signatureSeverity == Severity.Ok ? "Windows Defender ist aktiv." : "Windows Defender Signaturen sind älter als 7 Tage.",
            signatureSeverity == Severity.Ok ? "Keine Maßnahme erforderlich." : "Signaturupdate ausführen und Updateversorgung prüfen.",
            $"Modus: {defender.AMRunningMode}, Signaturalter: {defender.AntivirusSignatureAge} Tage, QuickScanAge: {defender.QuickScanAge}");
    }

    private async Task CheckFirewallAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Windows Firewall Profile werden geprüft..."));
        var profiles = await _powerShell.RunJsonArrayAsync<FirewallProfileInfo>(
            "$ProgressPreference='SilentlyContinue'; Get-NetFirewallProfile | Select-Object Name, Enabled, @{n='DefaultInboundAction';e={$_.DefaultInboundAction.ToString()}}, @{n='DefaultOutboundAction';e={$_.DefaultOutboundAction.ToString()}} | ConvertTo-Json -Depth 3 -Compress");

        if (profiles.Count == 0)
        {
            Add(report, "Windows Firewall", Severity.Warnung,
                "Windows Firewall Profile konnten nicht ausgelesen werden.",
                "Firewall-Konfiguration lokal prüfen.",
                "Get-NetFirewallProfile lieferte kein Ergebnis.");
            return;
        }

        var disabled = profiles.Where(profile => profile.Enabled != true).ToList();
        if (disabled.Count > 0)
        {
            Add(report, "Windows Firewall", Severity.Kritisch,
                "Mindestens ein Windows Firewall Profil ist deaktiviert.",
                "Firewall-Profile aktivieren und erlaubte Regeln gezielt prüfen.",
                string.Join("; ", disabled.Select(profile => profile.Name)));
            return;
        }

        Add(report, "Windows Firewall", Severity.Ok,
            "Alle Windows Firewall Profile sind aktiv.",
            "Keine Maßnahme erforderlich.",
            string.Join("; ", profiles.Select(profile => $"{profile.Name}: eingehend {profile.DefaultInboundAction}")));
    }

    private async Task CheckWindowsUpdateAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Windows Update Status wird geprüft..."));
        var update = await _powerShell.RunJsonObjectAsync<WindowsUpdateInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $wua = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
            $uso = Get-Service -Name UsoSvc -ErrorAction SilentlyContinue
            $hotfix = Get-HotFix -ErrorAction SilentlyContinue | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
            [pscustomobject]@{
                WuaStatus = if ($wua) { $wua.Status.ToString() } else { $null }
                WuaStartType = if ($wua) { $wua.StartType.ToString() } else { $null }
                UsoStatus = if ($uso) { $uso.Status.ToString() } else { $null }
                LatestHotFixId = if ($hotfix) { $hotfix.HotFixID } else { $null }
                LatestHotFixInstalledOn = if ($hotfix) { $hotfix.InstalledOn.ToString('o') } else { $null }
            } | ConvertTo-Json -Compress
            """);

        if (update is null)
        {
            Add(report, "Windows Update", Severity.Warnung,
                "Windows Update Status konnte nicht ausgelesen werden.",
                "Update-Dienste und Patchstand manuell prüfen.",
                "Keine Daten erhalten.");
            return;
        }

        if (update.WuaStartType?.Equals("Disabled", StringComparison.OrdinalIgnoreCase) == true)
        {
            Add(report, "Windows Update", Severity.Kritisch,
                "Der Windows Update Dienst ist deaktiviert.",
                "Windows Update Dienst wieder aktivieren oder Patchmanagement in Datto RMM prüfen.",
                $"wuauserv: {update.WuaStatus}, Starttyp: {update.WuaStartType}");
            return;
        }

        var latestPatch = TryParseDate(update.LatestHotFixInstalledOn);
        if (latestPatch is null)
        {
            Add(report, "Windows Update", Severity.Warnung,
                "Es wurde kein letzter Hotfix-Zeitpunkt gefunden.",
                "Patchstand manuell prüfen und Datto RMM Patchmanagement kontrollieren.",
                $"wuauserv: {update.WuaStatus}, UsoSvc: {update.UsoStatus}");
            return;
        }

        var age = (DateTime.Now - latestPatch.Value).TotalDays;
        var severity = age > 90 ? Severity.Kritisch : age > 45 ? Severity.Warnung : Severity.Ok;
        Add(report, "Windows Update", severity,
            severity == Severity.Ok ? "Windows Update Patchstand wirkt aktuell." : $"Der letzte erkannte Hotfix ist {Math.Round(age)} Tage alt.",
            severity == Severity.Ok ? "Keine Maßnahme erforderlich." : "Windows Updates anstoßen und Patchrichtlinien prüfen.",
            $"{update.LatestHotFixId} installiert am {latestPatch.Value:d}, wuauserv: {update.WuaStatus}");
    }

    private async Task CheckLocalAdminsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Lokale Administratoren werden geprüft..."));
        var admins = await _powerShell.RunJsonArrayAsync<PrincipalInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            if (Get-Command Get-LocalGroup -ErrorAction SilentlyContinue) {
                $group = Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue
                if ($group) {
                    Get-LocalGroupMember -Group $group.Name -ErrorAction SilentlyContinue |
                    Select-Object Name, ObjectClass, @{n='PrincipalSource';e={$_.PrincipalSource.ToString()}} |
                    ConvertTo-Json -Depth 3 -Compress
                }
            }
            """);

        if (admins.Count == 0)
        {
            Add(report, "Lokale Administratoren", Severity.Warnung,
                "Lokale Administratoren konnten nicht ausgelesen werden.",
                "Mit administrativer Sitzung erneut prüfen und lokale Admin-Gruppe manuell kontrollieren.",
                "Keine Mitglieder erhalten.");
            return;
        }

        var relevant = admins
            .Where(admin => !ContainsAny(admin.Name ?? string.Empty, new[] { "\\Administrator", "Administrator" }))
            .ToList();

        var severity = relevant.Count > 2 ? Severity.Warnung : Severity.Ok;
        Add(report, "Lokale Administratoren", severity,
            severity == Severity.Ok ? "Lokale Administratorengruppe ist überschaubar." : "Mehrere zusätzliche lokale Administratoren gefunden.",
            severity == Severity.Ok ? "Regelmäßig auf notwendige Konten prüfen." : "Nicht benötigte Administratorrechte entfernen oder begründen.",
            string.Join("; ", admins.Select(admin => $"{admin.Name} ({admin.ObjectClass})")));
    }

    private async Task CheckLocalUsersAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Lokale Benutzerkonten werden geprüft..."));
        var users = await _powerShell.RunJsonArrayAsync<LocalUserInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
                Get-LocalUser |
                Select-Object Name, Enabled, LastLogon, PasswordRequired, PasswordExpires, UserMayChangePassword |
                ConvertTo-Json -Depth 3 -Compress
            }
            """);

        if (users.Count == 0)
        {
            Add(report, "Lokale Benutzerkonten", Severity.Warnung,
                "Lokale Benutzerkonten konnten nicht ausgelesen werden.",
                "Lokale Benutzerverwaltung manuell kontrollieren.",
                "Get-LocalUser lieferte kein Ergebnis.");
            return;
        }

        var enabledUsers = users.Where(user => user.Enabled == true).ToList();
        var riskyUsers = enabledUsers.Where(user =>
            !ContainsAny(user.Name ?? string.Empty, new[] { "Administrator", "DefaultAccount", "Gast", "Guest", "WDAGUtilityAccount" }) &&
            user.PasswordRequired == false).ToList();

        if (riskyUsers.Count > 0)
        {
            Add(report, "Lokale Benutzerkonten", Severity.Kritisch,
                "Aktive lokale Benutzer ohne Passwortpflicht gefunden.",
                "Passwortpflicht aktivieren oder Konten deaktivieren, wenn sie nicht benötigt werden.",
                string.Join("; ", riskyUsers.Select(user => user.Name)));
            return;
        }

        var severity = enabledUsers.Count > 4 ? Severity.Warnung : Severity.Ok;
        Add(report, "Lokale Benutzerkonten", severity,
            severity == Severity.Ok ? "Aktive lokale Benutzerkonten wirken plausibel." : "Viele aktive lokale Benutzerkonten gefunden.",
            severity == Severity.Ok ? "Nicht benötigte Konten weiterhin deaktiviert lassen." : "Benötigte Konten dokumentieren und übrige deaktivieren.",
            string.Join("; ", enabledUsers.Select(user => user.Name)));
    }

    private async Task CheckRdpAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "RDP Status wird geprüft..."));
        var rdp = await _powerShell.RunJsonObjectAsync<RdpInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $deny = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
            $listening = Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue
            [pscustomobject]@{
                RdpEnabled = if ($null -eq $deny) { $null } else { $deny -eq 0 }
                Listening = [bool]$listening
            } | ConvertTo-Json -Compress
            """);

        if (rdp is null)
        {
            Add(report, "RDP Status", Severity.Warnung,
                "RDP Status konnte nicht ausgelesen werden.",
                "Remote Desktop Einstellungen manuell prüfen.",
                "Keine Daten erhalten.");
            return;
        }

        if (rdp.RdpEnabled == true || rdp.Listening == true)
        {
            Add(report, "RDP Status", Severity.Warnung,
                "Remote Desktop ist aktiviert oder Port 3389 lauscht.",
                "RDP nur bei Bedarf aktiv lassen, Zugriff einschränken und starke Authentifizierung sicherstellen.",
                $"RDP aktiviert: {rdp.RdpEnabled}, Port 3389 lauscht: {rdp.Listening}");
            return;
        }

        Add(report, "RDP Status", Severity.Ok,
            "Remote Desktop ist nicht aktiv.",
            "Keine Maßnahme erforderlich.",
            "fDenyTSConnections zeigt deaktiviertes RDP, Port 3389 lauscht nicht.");
    }

    private async Task CheckSmbSharesAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "SMB Freigaben werden geprüft..."));
        var shares = await _powerShell.RunJsonArrayAsync<ShareInfo>(
            "Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description, @{n='ShareState';e={$_.ShareState.ToString()}} | ConvertTo-Json -Depth 3 -Compress");

        var customShares = shares
            .Where(share => !string.IsNullOrWhiteSpace(share.Name) && !share.Name.EndsWith("$", StringComparison.Ordinal) && !share.Name.Equals("IPC$", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (customShares.Count == 0)
        {
            Add(report, "SMB Freigaben", Severity.Ok,
                "Keine zusätzlichen SMB Freigaben gefunden.",
                "Keine Maßnahme erforderlich.",
                "Nur administrative oder keine Freigaben erkannt.");
            return;
        }

        Add(report, "SMB Freigaben", Severity.Warnung,
            "Zusätzliche SMB Freigaben gefunden.",
            "Freigaben und Berechtigungen prüfen. Nur benötigte Freigaben aktiv lassen.",
            string.Join("; ", customShares.Select(share => $"{share.Name} -> {share.Path}")));
    }

    private async Task CheckListeningPortsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Offene Listening Ports werden geprüft..."));
        var ports = await _powerShell.RunJsonArrayAsync<PortInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') } |
            Select-Object LocalAddress, LocalPort, OwningProcess,
                @{n='ProcessName';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} |
            Sort-Object LocalPort |
            Select-Object -First 120 |
            ConvertTo-Json -Depth 3 -Compress
            """);

        if (ports.Count == 0)
        {
            Add(report, "Offene Listening Ports", Severity.Ok,
                "Keine extern lauschenden TCP Ports erkannt.",
                "Keine Maßnahme erforderlich.",
                "Loopback-Ports wurden ausgeblendet.");
            return;
        }

        var highRiskPorts = new HashSet<int> { 21, 23, 25, 80, 135, 139, 445, 3389, 5900, 5985, 5986, 5938, 6568, 7070, 8080, 8443, 8888 };
        var risky = ports.Where(port => highRiskPorts.Contains(port.LocalPort)).ToList();
        var severity = risky.Any(port => port.LocalPort is 23 or 3389 or 5985 or 5986) ? Severity.Warnung : Severity.Ok;

        Add(report, "Offene Listening Ports", severity,
            severity == Severity.Ok ? "Listening Ports wurden dokumentiert." : "Potentiell sensible Listening Ports gefunden.",
            severity == Severity.Ok ? "Ports regelmäßig gegen benötigte Anwendungen abgleichen." : "Zugriff über Firewall begrenzen und benötigte Dienste bestätigen.",
            Truncate(string.Join("; ", (risky.Count > 0 ? risky : ports).Select(port => $"{port.LocalAddress}:{port.LocalPort} ({port.ProcessName})")), 900));
    }

    private async Task CheckAutostartsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Autostarts werden geprüft..."));
        var autostarts = await _powerShell.RunJsonArrayAsync<StartupInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $items = @()
            $locations = @(
                @{Scope='HKLM'; Path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'},
                @{Scope='HKLM32'; Path='HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'},
                @{Scope='HKCU'; Path='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'}
            )
            foreach ($location in $locations) {
                $props = Get-ItemProperty -Path $location.Path -ErrorAction SilentlyContinue
                if ($props) {
                    foreach ($property in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
                        $items += [pscustomobject]@{Name=$property.Name; Command=[string]$property.Value; Location=$location.Scope}
                    }
                }
            }
            $startupPaths = @([Environment]::GetFolderPath('Startup'), "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
            foreach ($path in $startupPaths) {
                Get-ChildItem -Path $path -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $items += [pscustomobject]@{Name=$_.Name; Command=$_.FullName; Location='StartupFolder'}
                }
            }
            $items | ConvertTo-Json -Depth 3 -Compress
            """);

        var suspicious = autostarts.Where(item => IsSuspiciousCommand(item.Command)).ToList();
        if (suspicious.Count == 0)
        {
            Add(report, "Verdächtige Autostarts", Severity.Ok,
                "Keine verdächtigen Autostarts erkannt.",
                "Autostarts regelmäßig prüfen.",
                $"{autostarts.Count} Autostart-Einträge geprüft.");
            return;
        }

        Add(report, "Verdächtige Autostarts", Severity.Warnung,
            "Verdächtige Autostart-Einträge gefunden.",
            "Einträge prüfen, Hersteller verifizieren und nur nach Bestätigung entfernen.",
            Truncate(string.Join("; ", suspicious.Select(item => $"{item.Name}: {item.Command}")), 900));
    }

    private async Task CheckScheduledTasksAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Geplante Aufgaben werden geprüft..."));
        var tasks = await _powerShell.RunJsonArrayAsync<TaskInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskPath -notlike '\Microsoft\Windows\*' -and $_.State -ne 'Disabled' } |
            ForEach-Object {
                $task = $_
                foreach ($action in $task.Actions) {
                    [pscustomobject]@{
                        TaskName=$task.TaskName
                        TaskPath=$task.TaskPath
                        State=$task.State.ToString()
                        Execute=$action.Execute
                        Arguments=$action.Arguments
                    }
                }
            } | ConvertTo-Json -Depth 4 -Compress
            """);

        var suspicious = tasks.Where(task => IsSuspiciousCommand($"{task.Execute} {task.Arguments}")).ToList();
        if (suspicious.Count == 0)
        {
            Add(report, "Verdächtige geplante Aufgaben", Severity.Ok,
                "Keine verdächtigen geplanten Aufgaben erkannt.",
                "Nicht-Microsoft-Aufgaben regelmäßig gegen installierte Software abgleichen.",
                $"{tasks.Count} aktive Nicht-Microsoft-Aufgaben geprüft.");
            return;
        }

        Add(report, "Verdächtige geplante Aufgaben", Severity.Warnung,
            "Verdächtige geplante Aufgaben gefunden.",
            "Aufgabeninhalt, Auslöser und Hersteller prüfen. Deaktivierung nur nach Bestätigung.",
            Truncate(string.Join("; ", suspicious.Select(task => $"{task.TaskPath}{task.TaskName}: {task.Execute} {task.Arguments}")), 900));
    }

    private async Task CheckRemoteToolsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Fernwartungstools werden geprüft..."));
        var tools = await _powerShell.RunJsonArrayAsync<RemoteToolInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $patterns = @('AnyDesk','TeamViewer','RustDesk','Chrome Remote Desktop','ChromeRemoteDesktop','ScreenConnect','ConnectWise Control','ConnectWiseControl')
            $items = @()
            $paths = @(
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
            )
            foreach ($path in $paths) {
                Get-ItemProperty -Path $path -ErrorAction SilentlyContinue | Where-Object {
                    $name = $_.DisplayName
                    $patterns | Where-Object { $name -like "*$_*" }
                } | ForEach-Object {
                    $items += [pscustomobject]@{Tool=$_.DisplayName; Source='Installierte Software'; Details=$_.InstallLocation}
                }
            }
            Get-Service -ErrorAction SilentlyContinue | Where-Object {
                $text = "$($_.Name) $($_.DisplayName)"
                $patterns | Where-Object { $text -like "*$_*" }
            } | ForEach-Object {
                $items += [pscustomobject]@{Tool=$_.DisplayName; Source='Dienst'; Details="$($_.Name): $($_.Status)"}
            }
            Get-Process -ErrorAction SilentlyContinue | Where-Object {
                $text = $_.ProcessName
                $patterns | Where-Object { $text -like "*$_*" }
            } | ForEach-Object {
                $items += [pscustomobject]@{Tool=$_.ProcessName; Source='Prozess'; Details="PID $($_.Id)"}
            }
            $items | Sort-Object Tool, Source -Unique | ConvertTo-Json -Depth 4 -Compress
            """);

        if (tools.Count == 0)
        {
            Add(report, "Fernwartungstools", Severity.Ok,
                "Keine der geprüften Fernwartungstools gefunden.",
                "Keine Maßnahme erforderlich.",
                "Geprüft: AnyDesk, TeamViewer, RustDesk, Chrome Remote Desktop, ScreenConnect/ConnectWise Control.");
            return;
        }

        Add(report, "Fernwartungstools", Severity.Warnung,
            "Installierte oder aktive Fernwartungstools gefunden.",
            "Legitimität prüfen, unbenötigte Tools entfernen und Zugriff absichern.",
            Truncate(string.Join("; ", tools.Select(tool => $"{tool.Tool} ({tool.Source}: {tool.Details})")), 900));
    }

    private async Task CheckDnsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "DNS Server Konfiguration wird geprüft..."));
        var dnsServers = await _powerShell.RunJsonArrayAsync<DnsInfo>(
            "Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, ServerAddresses | ConvertTo-Json -Depth 4 -Compress");

        var configured = dnsServers.Where(dns => dns.ServerAddresses?.Count > 0).ToList();
        if (configured.Count == 0)
        {
            Add(report, "DNS Server Konfiguration", Severity.Warnung,
                "Keine IPv4 DNS Server gefunden.",
                "Netzwerkadapter und DHCP-Konfiguration prüfen.",
                "Keine ServerAddresses ausgelesen.");
            return;
        }

        var publicServers = configured
            .SelectMany(dns => dns.ServerAddresses!.Select(server => $"{dns.InterfaceAlias}: {server}"))
            .Where(entry => !IsPrivateDns(entry.Split(": ").Last()))
            .ToList();

        var severity = publicServers.Count > 0 ? Severity.Warnung : Severity.Ok;
        Add(report, "DNS Server Konfiguration", severity,
            severity == Severity.Ok ? "DNS Server sind konfiguriert und wirken intern/privat." : "Öffentliche DNS Server sind konfiguriert.",
            severity == Severity.Ok ? "Keine Maßnahme erforderlich." : "Prüfen, ob öffentliche DNS Server gewünscht sind und DNS-Filterung berücksichtigt ist.",
            string.Join("; ", configured.Select(dns => $"{dns.InterfaceAlias}: {string.Join(", ", dns.ServerAddresses ?? new List<string>())}")));
    }

    private async Task CheckBitLockerAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "BitLocker Status wird geprüft..."));
        var volumes = await _powerShell.RunJsonArrayAsync<BitLockerInfo>(
            "if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { Get-BitLockerVolume | Select-Object MountPoint, @{n='VolumeStatus';e={$_.VolumeStatus.ToString()}}, @{n='ProtectionStatus';e={$_.ProtectionStatus.ToString()}}, EncryptionPercentage | ConvertTo-Json -Depth 4 -Compress }",
            TimeSpan.FromSeconds(35));

        if (volumes.Count == 0)
        {
            Add(report, "BitLocker Status", Severity.Warnung,
                "BitLocker Status konnte nicht ausgelesen werden.",
                "BitLocker manuell prüfen. Auf Windows Home oder ohne Modul kann die Abfrage fehlen.",
                "Get-BitLockerVolume lieferte kein Ergebnis.");
            return;
        }

        var systemVolume = volumes.FirstOrDefault(volume => string.Equals(volume.MountPoint, "C:", StringComparison.OrdinalIgnoreCase)) ?? volumes.First();
        var protectedOn = string.Equals(systemVolume.ProtectionStatus, "On", StringComparison.OrdinalIgnoreCase) || string.Equals(systemVolume.ProtectionStatus, "1", StringComparison.OrdinalIgnoreCase);
        var encrypted = string.Equals(systemVolume.VolumeStatus, "FullyEncrypted", StringComparison.OrdinalIgnoreCase) || systemVolume.EncryptionPercentage >= 95;

        if (!protectedOn || !encrypted)
        {
            Add(report, "BitLocker Status", Severity.Kritisch,
                "Systemlaufwerk ist nicht vollständig mit aktivem BitLocker geschützt.",
                "BitLocker aktivieren, Wiederherstellungsschlüssel sicher dokumentieren und Schutzstatus erneut prüfen.",
                $"{systemVolume.MountPoint}: {systemVolume.VolumeStatus}, Schutz: {systemVolume.ProtectionStatus}, {systemVolume.EncryptionPercentage}%");
            return;
        }

        Add(report, "BitLocker Status", Severity.Ok,
            "Systemlaufwerk ist mit BitLocker geschützt.",
            "Wiederherstellungsschlüssel weiterhin sicher verwalten.",
            $"{systemVolume.MountPoint}: {systemVolume.VolumeStatus}, Schutz: {systemVolume.ProtectionStatus}");
    }

    private async Task CheckFailedLoginsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Fehlgeschlagene Logins werden geprüft..."));
        var failedLogins = await _powerShell.RunJsonObjectAsync<EventCountInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $start = (Get-Date).AddDays(-7)
            $events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=$start} -ErrorAction SilentlyContinue
            $samples = $events | Select-Object -First 5 | ForEach-Object { $_.TimeCreated.ToString('s') + ' - ' + ($_.ProviderName) }
            [pscustomobject]@{Count=($events | Measure-Object).Count; Samples=$samples} | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(45));

        if (failedLogins is null)
        {
            Add(report, "Fehlgeschlagene Logins", Severity.Warnung,
                "Fehlgeschlagene Logins konnten nicht ausgelesen werden.",
                "Security-Eventlog und Berechtigungen prüfen.",
                "Keine Ereignisdaten erhalten.");
            return;
        }

        var severity = failedLogins.Count > 50 ? Severity.Kritisch : failedLogins.Count > 0 ? Severity.Warnung : Severity.Ok;
        Add(report, "Fehlgeschlagene Logins", severity,
            severity == Severity.Ok ? "Keine fehlgeschlagenen Logins in den letzten 7 Tagen gefunden." : $"{failedLogins.Count} fehlgeschlagene Logins in den letzten 7 Tagen gefunden.",
            severity == Severity.Ok ? "Keine Maßnahme erforderlich." : "Ursache prüfen: falsche gespeicherte Kennwörter, Brute-Force-Versuche oder fehlerhafte Dienste.",
            string.Join("; ", failedLogins.Samples ?? Array.Empty<string>()));
    }

    private async Task CheckPowerShellEventsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "PowerShell Ereignisse werden geprüft..."));
        var events = await _powerShell.RunJsonObjectAsync<EventCountInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $start = (Get-Date).AddDays(-7)
            $patterns = 'EncodedCommand|FromBase64String|DownloadString|Invoke-WebRequest|IEX|AmsiUtils|Set-MpPreference|Add-MpPreference|ExecutionPolicy Bypass|Invoke-Expression|Mimikatz'
            $events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103,4104; StartTime=$start} -ErrorAction SilentlyContinue |
                Where-Object { $_.Message -match $patterns }
            $samples = $events | Select-Object -First 5 | ForEach-Object { $_.TimeCreated.ToString('s') + ' - Event ' + $_.Id }
            [pscustomobject]@{Count=($events | Measure-Object).Count; Samples=$samples} | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(45));

        if (events is null)
        {
            Add(report, "Verdächtige PowerShell Ereignisse", Severity.Warnung,
                "PowerShell Ereignisse konnten nicht ausgelesen werden.",
                "PowerShell Operational Log prüfen und Script Block Logging erwägen.",
                "Keine Ereignisdaten erhalten.");
            return;
        }

        var severity = events.Count > 10 ? Severity.Kritisch : events.Count > 0 ? Severity.Warnung : Severity.Ok;
        Add(report, "Verdächtige PowerShell Ereignisse", severity,
            severity == Severity.Ok ? "Keine verdächtigen PowerShell Ereignisse in den letzten 7 Tagen gefunden." : $"{events.Count} verdächtige PowerShell Ereignisse in den letzten 7 Tagen gefunden.",
            severity == Severity.Ok ? "Keine Maßnahme erforderlich." : "Ereignisse prüfen, betroffene Benutzer und Prozesse korrelieren und EDR-Timeline vergleichen.",
            string.Join("; ", events.Samples ?? Array.Empty<string>()));
    }

    private static void CalculateRisk(SecurityReport report)
    {
        var score = report.Funde.Sum(finding => finding.Schweregrad switch
        {
            Severity.Kritisch => 16,
            Severity.Warnung => 7,
            _ => 0
        });

        report.Risikowert = Math.Clamp(score, 0, 100);
        report.Ergebnis = report.Risikowert <= 30 ? "OK" : report.Risikowert <= 60 ? "Warnung" : "Kritisch";
    }

    private static void Add(SecurityReport report, string area, Severity severity, string description, string recommendation, string details)
    {
        report.Funde.Add(new SecurityFinding
        {
            Bereich = area,
            Schweregrad = severity,
            Beschreibung = description,
            Empfehlung = recommendation,
            Details = details
        });
    }

    private static bool ContainsAny(string value, IEnumerable<string> patterns)
    {
        return patterns.Any(pattern => value.Contains(pattern, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsRunning(string? status)
    {
        return status?.Equals("Running", StringComparison.OrdinalIgnoreCase) == true;
    }

    private static string FormatService(ServiceInfo service)
    {
        var path = string.IsNullOrWhiteSpace(service.PathName) ? string.Empty : $", {service.PathName}";
        return $"{service.DisplayName ?? service.Name} ({service.Name}, {service.Status}{path})";
    }

    private static string ServiceSearchText(ServiceInfo service, bool includePath)
    {
        return includePath
            ? $"{service.Name} {service.DisplayName} {service.PathName}"
            : $"{service.Name} {service.DisplayName}";
    }

    private static DateTime? TryParseDate(string? value)
    {
        return DateTime.TryParse(value, out var date) ? date : null;
    }

    private static bool IsSuspiciousCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        var suspiciousPatterns = new[]
        {
            "powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
            "appdata\\local\\temp", "\\temp\\", "programdata\\", "downloadstring", "encodedcommand", "-enc ", "frombase64string"
        };

        return ContainsAny(command, suspiciousPatterns);
    }

    private static bool IsPrivateDns(string server)
    {
        if (!System.Net.IPAddress.TryParse(server, out var ip))
        {
            return true;
        }

        var bytes = ip.GetAddressBytes();
        return bytes.Length == 4 &&
               (bytes[0] == 10 ||
                bytes[0] == 127 ||
                (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                (bytes[0] == 192 && bytes[1] == 168) ||
                (bytes[0] == 169 && bytes[1] == 254));
    }

    private static string Truncate(string value, int maxLength)
    {
        return value.Length <= maxLength ? value : value[..maxLength] + "...";
    }

    private sealed class ServiceInfo
    {
        public string? Name { get; set; }
        public string? DisplayName { get; set; }
        public string? Status { get; set; }
        public string? PathName { get; set; }
    }

    private sealed class ProcessInfo
    {
        public string? ProcessName { get; set; }
        public int Id { get; set; }
        public string? Path { get; set; }
    }

    private sealed class DefenderInfo
    {
        public bool? AMServiceEnabled { get; set; }
        public bool? AntivirusEnabled { get; set; }
        public bool? AntispywareEnabled { get; set; }
        public bool? RealTimeProtectionEnabled { get; set; }
        public bool? NISEnabled { get; set; }
        public string? AMRunningMode { get; set; }
        public int AntivirusSignatureAge { get; set; }
        public int QuickScanAge { get; set; }
        public int FullScanAge { get; set; }
    }

    private sealed class FirewallProfileInfo
    {
        public string? Name { get; set; }
        public bool? Enabled { get; set; }
        public string? DefaultInboundAction { get; set; }
        public string? DefaultOutboundAction { get; set; }
    }

    private sealed class WindowsUpdateInfo
    {
        public string? WuaStatus { get; set; }
        public string? WuaStartType { get; set; }
        public string? UsoStatus { get; set; }
        public string? LatestHotFixId { get; set; }
        public string? LatestHotFixInstalledOn { get; set; }
    }

    private sealed class PrincipalInfo
    {
        public string? Name { get; set; }
        public string? ObjectClass { get; set; }
        public string? PrincipalSource { get; set; }
    }

    private sealed class LocalUserInfo
    {
        public string? Name { get; set; }
        public bool? Enabled { get; set; }
        public bool? PasswordRequired { get; set; }
        public bool? PasswordExpires { get; set; }
        public bool? UserMayChangePassword { get; set; }
    }

    private sealed class RdpInfo
    {
        public bool? RdpEnabled { get; set; }
        public bool Listening { get; set; }
    }

    private sealed class ShareInfo
    {
        public string? Name { get; set; }
        public string? Path { get; set; }
        public string? Description { get; set; }
        public string? ShareState { get; set; }
    }

    private sealed class PortInfo
    {
        public string? LocalAddress { get; set; }
        public int LocalPort { get; set; }
        public int OwningProcess { get; set; }
        public string? ProcessName { get; set; }
    }

    private sealed class StartupInfo
    {
        public string? Name { get; set; }
        public string? Command { get; set; }
        public string? Location { get; set; }
    }

    private sealed class TaskInfo
    {
        public string? TaskName { get; set; }
        public string? TaskPath { get; set; }
        public string? State { get; set; }
        public string? Execute { get; set; }
        public string? Arguments { get; set; }
    }

    private sealed class RemoteToolInfo
    {
        public string? Tool { get; set; }
        public string? Source { get; set; }
        public string? Details { get; set; }
    }

    private sealed class DnsInfo
    {
        public string? InterfaceAlias { get; set; }
        public List<string>? ServerAddresses { get; set; }
    }

    private sealed class BitLockerInfo
    {
        public string? MountPoint { get; set; }
        public string? VolumeStatus { get; set; }
        public string? ProtectionStatus { get; set; }
        public int EncryptionPercentage { get; set; }
    }

    private sealed class EventCountInfo
    {
        public int Count { get; set; }

        [JsonConverter(typeof(SingleOrArrayStringConverter))]
        public string[]? Samples { get; set; }
    }
}
