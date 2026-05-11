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

        await CheckDattoServicesAsync(report, progress, 4);
        await CheckDefenderAsync(report, progress, 8);
        await CheckDefenderEventsAsync(report, progress, 12);
        await CheckFirewallAsync(report, progress, 16);
        await CheckWindowsUpdateAsync(report, progress, 20);
        await CheckLocalAdminsAsync(report, progress, 24);
        await CheckLocalUsersAsync(report, progress, 28);
        await CheckRdpAsync(report, progress, 32);
        await CheckSmbSharesAsync(report, progress, 36);
        await CheckListeningPortsAsync(report, progress, 40);
        await CheckActiveConnectionsAsync(report, progress, 44);
        await CheckSuspiciousProcessesAsync(report, progress, 50);
        await CheckAutostartsAsync(report, progress, 56);
        await CheckScheduledTasksAsync(report, progress, 62);
        await CheckWmiPersistenceAsync(report, progress, 68);
        await CheckRegistryPersistenceAsync(report, progress, 74);
        await CheckRemoteToolsAsync(report, progress, 78);
        await CheckDnsAsync(report, progress, 82);
        await CheckHostsAndProxyAsync(report, progress, 86);
        await CheckBitLockerAsync(report, progress, 90);
        await CheckServiceInstallEventsAsync(report, progress, 92);
        await CheckRansomwareIndicatorsAsync(report, progress, 94);
        await CheckFailedLoginsAsync(report, progress, 96);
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

    private async Task CheckDefenderEventsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Defender Ereignisse werden geprüft..."));
        var events = await _powerShell.RunJsonObjectAsync<EventCountInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $start = (Get-Date).AddDays(-14)
            $ids = 1116,1117,1121,5007
            $events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=$ids; StartTime=$start} -ErrorAction SilentlyContinue
            $samples = $events | Select-Object -First 8 | ForEach-Object {
                $msg = $_.Message -replace "`r|`n",' '
                if ($msg.Length -gt 160) { $msg = $msg.Substring(0,160) + '...' }
                $_.TimeCreated.ToString('s') + ' - Event ' + $_.Id + ' - ' + $msg
            }
            [pscustomobject]@{
                Count=($events | Measure-Object).Count
                CriticalCount=($events | Where-Object { $_.Id -in 1116,1117,1121 } | Measure-Object).Count
                Samples=$samples
            } | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(45));

        if (events is null)
        {
            Add(report, "Defender Ereignisse", Severity.Warnung,
                "Defender Ereignisse konnten nicht ausgelesen werden.",
                "Defender Operational Log manuell prüfen oder gegen Datto AV/EDR Events korrelieren.",
                "Keine Ereignisdaten erhalten.");
            return;
        }

        var severity = events.CriticalCount > 0 ? Severity.Kritisch : events.Count > 0 ? Severity.Warnung : Severity.Ok;
        Add(report, "Defender Ereignisse", severity,
            severity == Severity.Ok ? "Keine Defender Fund- oder Manipulationsereignisse in den letzten 14 Tagen gefunden." : $"{events.Count} relevante Defender Ereignisse in den letzten 14 Tagen gefunden.",
            severity == Severity.Ok ? "Keine Maßnahme erforderlich." : "Ereignisse mit Datto AV/EDR abgleichen und betroffene Dateien/Benutzer prüfen.",
            string.Join("; ", events.Samples ?? Array.Empty<string>()));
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

    private async Task CheckActiveConnectionsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Aktive Netzwerkverbindungen werden geprüft..."));
        var connections = await _powerShell.RunJsonArrayAsync<NetworkConnectionInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            function Test-PrivateAddress($address) {
                if ([string]::IsNullOrWhiteSpace($address)) { return $true }
                if ($address -in @('127.0.0.1','::1','0.0.0.0','::')) { return $true }
                $parsed = $null
                if (-not [System.Net.IPAddress]::TryParse($address, [ref]$parsed)) { return $false }
                $bytes = $parsed.GetAddressBytes()
                if ($bytes.Length -ne 4) { return $true }
                return ($bytes[0] -eq 10 -or $bytes[0] -eq 127 -or ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254))
            }
            Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
            Where-Object { -not (Test-PrivateAddress $_.RemoteAddress) } |
            ForEach-Object {
                $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
                [pscustomobject]@{
                    LocalAddress=$_.LocalAddress
                    LocalPort=$_.LocalPort
                    RemoteAddress=$_.RemoteAddress
                    RemotePort=$_.RemotePort
                    OwningProcess=$_.OwningProcess
                    ProcessName=if ($proc) { $proc.ProcessName } else { $null }
                    Path=if ($proc) { try { $proc.Path } catch { $null } } else { $null }
                }
            } | Sort-Object RemoteAddress, RemotePort | Select-Object -First 100 | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(35));

        if (connections.Count == 0)
        {
            Add(report, "Aktive Netzwerkverbindungen", Severity.Ok,
                "Keine externen etablierten TCP-Verbindungen erkannt.",
                "Keine Maßnahme erforderlich.",
                "Private, lokale und Loopback-Adressen wurden ausgeblendet.");
            return;
        }

        var riskyPorts = new HashSet<int> { 23, 4444, 5555, 6666, 6667, 1337, 31337, 3389, 5900, 9001, 9050 };
        var suspicious = connections
            .Where(connection => riskyPorts.Contains(connection.RemotePort) || IsSuspiciousPath(connection.Path))
            .ToList();

        var severity = suspicious.Count > 0 ? Severity.Warnung : Severity.Ok;
        Add(report, "Aktive Netzwerkverbindungen", severity,
            severity == Severity.Ok ? "Externe Verbindungen wurden dokumentiert." : "Auffällige externe Verbindungen gefunden.",
            severity == Severity.Ok ? "Bei Verdacht Prozessnamen und Zieladressen mit Datto EDR korrelieren." : "Prozesspfad, Zieladresse und EDR-Timeline prüfen.",
            Truncate(string.Join("; ", (suspicious.Count > 0 ? suspicious : connections.Take(20)).Select(connection => $"{connection.ProcessName} PID {connection.OwningProcess}: {connection.RemoteAddress}:{connection.RemotePort} ({connection.Path})")), 900));
    }

    private async Task CheckSuspiciousProcessesAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Verdächtige Prozesse werden geprüft..."));
        var processes = await _powerShell.RunJsonArrayAsync<SuspiciousProcessInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $items = @()
            $commandPattern = 'EncodedCommand|FromBase64String|DownloadString|Invoke-WebRequest|IEX|ExecutionPolicy Bypass|Invoke-Expression'
            $userWritablePattern = '\\AppData\\|\\Temp\\|\\Downloads\\|\\Users\\Public\\|\\ProgramData\\'
            Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath } | ForEach-Object {
                $path = $_.ExecutablePath
                $cmd = [string]$_.CommandLine
                $isUserWritable = $path -match $userWritablePattern
                $hasSuspiciousCommand = $cmd -match $commandPattern
                $status = $null
                $signer = $null
                if (Test-Path -LiteralPath $path) {
                    $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction SilentlyContinue
                    if ($sig) {
                        $status = $sig.Status.ToString()
                        $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
                    }
                }
                $invalidSignature = $status -and $status -ne 'Valid'
                if ($hasSuspiciousCommand -or ($isUserWritable -and $invalidSignature)) {
                    $reason = @()
                    if ($hasSuspiciousCommand) { $reason += 'verdächtige Kommandozeile' }
                    if ($isUserWritable) { $reason += 'läuft aus benutzer-/temporärem Pfad' }
                    if ($invalidSignature) { $reason += 'keine gültige Signatur' }
                    $items += [pscustomobject]@{
                        Name=$_.Name
                        ProcessId=$_.ProcessId
                        Path=$path
                        SignatureStatus=$status
                        Signer=$signer
                        Reason=($reason -join ', ')
                    }
                }
            }
            $items | Select-Object -First 80 | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(60));

        if (processes.Count == 0)
        {
            Add(report, "Verdächtige Prozesse", Severity.Ok,
                "Keine verdächtigen laufenden Prozesse nach Pfad, Signatur und Kommandozeile erkannt.",
                "Bei Verdacht zusätzlich Datto EDR Prozessbaum und Hash-Reputation prüfen.",
                "Geprüft: Benutzerpfade, temporäre Pfade, Signaturstatus und verdächtige Script-Parameter.");
            return;
        }

        var critical = processes.Any(process => process.Reason?.Contains("verdächtige Kommandozeile", StringComparison.OrdinalIgnoreCase) == true);
        Add(report, "Verdächtige Prozesse", critical ? Severity.Kritisch : Severity.Warnung,
            $"{processes.Count} auffällige laufende Prozesse gefunden.",
            "Prozesspfad, digitale Signatur, Hash und Elternprozess in Datto EDR prüfen.",
            Truncate(string.Join("; ", processes.Select(process => $"{process.Name} PID {process.ProcessId}: {process.Reason}, {process.Path}, Signatur: {process.SignatureStatus}")), 1000));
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

    private async Task CheckWmiPersistenceAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "WMI Persistenz wird geprüft..."));
        var entries = await _powerShell.RunJsonArrayAsync<PersistenceInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $items = @()
            $filters = Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction SilentlyContinue
            foreach ($filter in $filters | Where-Object { $_.Name -notlike 'SCM Event Log*' }) {
                $items += [pscustomobject]@{Type='WMI Event Filter'; Name=$filter.Name; Details=$filter.Query}
            }
            $consumers = Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue
            foreach ($consumer in $consumers) {
                $items += [pscustomobject]@{Type='WMI CommandLine Consumer'; Name=$consumer.Name; Details=($consumer.CommandLineTemplate)}
            }
            $scripts = Get-CimInstance -Namespace root/subscription -ClassName ActiveScriptEventConsumer -ErrorAction SilentlyContinue
            foreach ($script in $scripts) {
                $items += [pscustomobject]@{Type='WMI ActiveScript Consumer'; Name=$script.Name; Details=($script.ScriptingEngine + ': ' + $script.ScriptText)}
            }
            $bindings = Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue
            foreach ($binding in $bindings | Where-Object { "$($_.Filter) $($_.Consumer)" -notmatch 'SCM Event Log' }) {
                $items += [pscustomobject]@{Type='WMI Binding'; Name='FilterToConsumer'; Details=($binding.Filter + ' -> ' + $binding.Consumer)}
            }
            $items | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(40));

        if (entries.Count == 0)
        {
            Add(report, "WMI Persistenz", Severity.Ok,
                "Keine WMI Event-Persistenz gefunden.",
                "Keine Maßnahme erforderlich.",
                "root\\subscription wurde auf Filter, Consumer und Bindings geprüft.");
            return;
        }

        var critical = entries.Any(entry => entry.Type?.Contains("Consumer", StringComparison.OrdinalIgnoreCase) == true);
        Add(report, "WMI Persistenz", critical ? Severity.Kritisch : Severity.Warnung,
            "WMI Event-Persistenz gefunden.",
            "Einträge prüfen und mit installierter Management-/Security-Software abgleichen.",
            Truncate(string.Join("; ", entries.Select(entry => $"{entry.Type}: {entry.Name} - {entry.Details}")), 1000));
    }

    private async Task CheckRegistryPersistenceAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Registry Persistenz wird geprüft..."));
        var entries = await _powerShell.RunJsonArrayAsync<RegistryFindingInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $items = @()
            $winlogon = Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
            if ($winlogon) {
                if ($winlogon.Shell -and $winlogon.Shell -ne 'explorer.exe') {
                    $items += [pscustomobject]@{Location='Winlogon Shell'; Name='Shell'; Value=[string]$winlogon.Shell; Severity='Kritisch'}
                }
                if ($winlogon.Userinit -and $winlogon.Userinit -notmatch '^[A-Za-z]:\\Windows\\system32\\userinit\.exe,?$') {
                    $items += [pscustomobject]@{Location='Winlogon Userinit'; Name='Userinit'; Value=[string]$winlogon.Userinit; Severity='Kritisch'}
                }
            }
            Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
                $props = Get-ItemProperty -Path $_.PsPath -Name Debugger -ErrorAction SilentlyContinue
                if ($props.Debugger) {
                    $items += [pscustomobject]@{Location='Image File Execution Options'; Name=$_.PSChildName; Value=[string]$props.Debugger; Severity='Kritisch'}
                }
            }
            $appInitPaths = @(
                'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows',
                'HKLM:\Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'
            )
            foreach ($path in $appInitPaths) {
                $props = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
                if ($props -and $props.AppInit_DLLs) {
                    $items += [pscustomobject]@{Location=$path; Name='AppInit_DLLs'; Value=[string]$props.AppInit_DLLs; Severity='Warnung'}
                }
            }
            $items | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(35));

        if (entries.Count == 0)
        {
            Add(report, "Registry Persistenz", Severity.Ok,
                "Keine auffälligen Registry-Persistenzstellen gefunden.",
                "Keine Maßnahme erforderlich.",
                "Geprüft: Winlogon Shell/Userinit, IFEO Debugger, AppInit_DLLs.");
            return;
        }

        var critical = entries.Any(entry => entry.Severity?.Equals("Kritisch", StringComparison.OrdinalIgnoreCase) == true);
        Add(report, "Registry Persistenz", critical ? Severity.Kritisch : Severity.Warnung,
            "Auffällige Registry-Persistenz gefunden.",
            "Einträge mit EDR-Timeline und installierter Software abgleichen. Keine automatische Änderung durchführen.",
            Truncate(string.Join("; ", entries.Select(entry => $"{entry.Location}\\{entry.Name}: {entry.Value}")), 1000));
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

    private async Task CheckHostsAndProxyAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Hosts-Datei und Proxy werden geprüft..."));
        var entries = await _powerShell.RunJsonArrayAsync<HostProxyInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $items = @()
            $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
            if (Test-Path -LiteralPath $hosts) {
                Get-Content -LiteralPath $hosts -ErrorAction SilentlyContinue | Where-Object {
                    $line = $_.Trim()
                    $line -and -not $line.StartsWith('#') -and $line -notmatch 'localhost|broadcasthost|^::1|^127\.0\.0\.1'
                } | ForEach-Object {
                    $items += [pscustomobject]@{Type='Hosts-Datei'; Name='Eintrag'; Value=$_}
                }
            }
            $internet = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
            if ($internet -and $internet.ProxyEnable -eq 1 -and $internet.ProxyServer) {
                $items += [pscustomobject]@{Type='Benutzer-Proxy'; Name='ProxyServer'; Value=[string]$internet.ProxyServer}
            }
            $winHttp = (netsh winhttp show proxy) 2>$null | Out-String
            if ($winHttp -and $winHttp -notmatch 'Direktzugriff|Direct access|no proxy server') {
                $items += [pscustomobject]@{Type='WinHTTP-Proxy'; Name='Proxy'; Value=($winHttp -replace "`r|`n",' ').Trim()}
            }
            $items | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(30));

        if (entries.Count == 0)
        {
            Add(report, "Hosts-Datei und Proxy", Severity.Ok,
                "Keine auffälligen Hosts- oder Proxy-Einträge gefunden.",
                "Keine Maßnahme erforderlich.",
                "Hosts-Datei, Benutzer-Proxy und WinHTTP-Proxy wurden geprüft.");
            return;
        }

        Add(report, "Hosts-Datei und Proxy", Severity.Warnung,
            "Hosts- oder Proxy-Einträge gefunden.",
            "Einträge auf legitime DNS-/Proxy-Vorgaben prüfen. Manipulation kann Webverkehr umleiten.",
            Truncate(string.Join("; ", entries.Select(entry => $"{entry.Type} {entry.Name}: {entry.Value}")), 900));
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

    private async Task CheckServiceInstallEventsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Neue Dienstinstallationen werden geprüft..."));
        var events = await _powerShell.RunJsonObjectAsync<EventCountInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $start = (Get-Date).AddDays(-14)
            $events = Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=$start} -ErrorAction SilentlyContinue
            $samples = $events | Select-Object -First 8 | ForEach-Object {
                $msg = $_.Message -replace "`r|`n",' '
                if ($msg.Length -gt 180) { $msg = $msg.Substring(0,180) + '...' }
                $_.TimeCreated.ToString('s') + ' - ' + $msg
            }
            [pscustomobject]@{Count=($events | Measure-Object).Count; Samples=$samples} | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(45));

        if (events is null)
        {
            Add(report, "Neue Dienstinstallationen", Severity.Warnung,
                "Dienstinstallationsereignisse konnten nicht ausgelesen werden.",
                "System-Eventlog manuell auf Event ID 7045 prüfen.",
                "Keine Ereignisdaten erhalten.");
            return;
        }

        Add(report, "Neue Dienstinstallationen", events.Count > 0 ? Severity.Warnung : Severity.Ok,
            events.Count > 0 ? $"{events.Count} neue Dienstinstallationen in den letzten 14 Tagen gefunden." : "Keine neuen Dienstinstallationen in den letzten 14 Tagen gefunden.",
            events.Count > 0 ? "Neue Dienste mit Installationszeitpunkt, Pfad und Datto RMM/EDR-Aktivitäten abgleichen." : "Keine Maßnahme erforderlich.",
            string.Join("; ", events.Samples ?? Array.Empty<string>()));
    }

    private async Task CheckRansomwareIndicatorsAsync(SecurityReport report, IProgress<ScanProgress>? progress, int percent)
    {
        progress?.Report(new ScanProgress(percent, "Ransomware-Indikatoren werden geprüft..."));
        var indicators = await _powerShell.RunJsonArrayAsync<RansomwareInfo>(
            """
            $ProgressPreference='SilentlyContinue'
            $items = @()
            $start = (Get-Date).AddDays(-14)
            $pattern = 'vssadmin.*delete|delete shadows|wbadmin.*delete|bcdedit.*recoveryenabled|shadowcopy.*delete|cipher.exe|wevtutil.*cl'
            $security = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$start} -ErrorAction SilentlyContinue |
                Where-Object { $_.Message -match $pattern } |
                Select-Object -First 10
            foreach ($event in $security) {
                $items += [pscustomobject]@{Indicator='Verdächtige Prozessausführung'; Details=($event.TimeCreated.ToString('s') + ' - Event 4688 - ' + (($event.Message -replace "`r|`n",' ')))}
            }
            $ps = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4103,4104; StartTime=$start} -ErrorAction SilentlyContinue |
                Where-Object { $_.Message -match $pattern } |
                Select-Object -First 10
            foreach ($event in $ps) {
                $items += [pscustomobject]@{Indicator='Verdächtiger PowerShell-Befehl'; Details=($event.TimeCreated.ToString('s') + ' - Event ' + $event.Id)}
            }
            $notePatterns = @('*DECRYPT*.*','*RECOVER*.*','*RESTORE*.*','*READ_ME*.*','*HOW_TO_DECRYPT*.*')
            $roots = @("$env:USERPROFILE\Desktop","$env:USERPROFILE\Documents","$env:PUBLIC\Desktop")
            foreach ($root in $roots) {
                foreach ($notePattern in $notePatterns) {
                    Get-ChildItem -Path $root -Filter $notePattern -File -ErrorAction SilentlyContinue |
                        Where-Object { $_.LastWriteTime -ge $start } |
                        Select-Object -First 10 |
                        ForEach-Object {
                            $items += [pscustomobject]@{Indicator='Mögliche Ransomware-Notiz'; Details=$_.FullName}
                        }
                }
            }
            $items | Select-Object -First 30 | ConvertTo-Json -Depth 4 -Compress
            """,
            TimeSpan.FromSeconds(55));

        if (indicators.Count == 0)
        {
            Add(report, "Ransomware-Indikatoren", Severity.Ok,
                "Keine offensichtlichen Ransomware-Indikatoren gefunden.",
                "Keine Maßnahme erforderlich. Bei Verdacht zusätzlich Datto EDR Timeline und Dateisystemänderungen prüfen.",
                "Geprüft: Schattenkopie-/Backup-Löschbefehle, PowerShell-Spuren und typische Notizdateien.");
            return;
        }

        Add(report, "Ransomware-Indikatoren", Severity.Kritisch,
            "Mögliche Ransomware-Indikatoren gefunden.",
            "System isolieren, Datto EDR prüfen und keine Bereinigung ohne bestätigte Analyse durchführen.",
            Truncate(string.Join("; ", indicators.Select(indicator => $"{indicator.Indicator}: {indicator.Details}")), 1000));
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

    private static bool IsSuspiciousPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var suspiciousPatterns = new[]
        {
            "\\appdata\\", "\\temp\\", "\\downloads\\", "\\users\\public\\", "\\programdata\\"
        };

        return ContainsAny(path, suspiciousPatterns) &&
               !ContainsAny(path, new[] { "\\program files\\", "\\program files (x86)\\", "\\windows\\system32\\", "\\windows\\syswow64\\" });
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

    private sealed class SuspiciousProcessInfo
    {
        public string? Name { get; set; }
        public int ProcessId { get; set; }
        public string? Path { get; set; }
        public string? SignatureStatus { get; set; }
        public string? Signer { get; set; }
        public string? Reason { get; set; }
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

    private sealed class NetworkConnectionInfo
    {
        public string? LocalAddress { get; set; }
        public int LocalPort { get; set; }
        public string? RemoteAddress { get; set; }
        public int RemotePort { get; set; }
        public int OwningProcess { get; set; }
        public string? ProcessName { get; set; }
        public string? Path { get; set; }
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

    private sealed class PersistenceInfo
    {
        public string? Type { get; set; }
        public string? Name { get; set; }
        public string? Details { get; set; }
    }

    private sealed class RegistryFindingInfo
    {
        public string? Location { get; set; }
        public string? Name { get; set; }
        public string? Value { get; set; }
        public string? Severity { get; set; }
    }

    private sealed class HostProxyInfo
    {
        public string? Type { get; set; }
        public string? Name { get; set; }
        public string? Value { get; set; }
    }

    private sealed class RansomwareInfo
    {
        public string? Indicator { get; set; }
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
        public int CriticalCount { get; set; }

        [JsonConverter(typeof(SingleOrArrayStringConverter))]
        public string[]? Samples { get; set; }
    }
}
