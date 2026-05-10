using System.Collections.ObjectModel;

namespace BiesenbergerIT.EndpointSicherheitscheck.Models;

public enum Severity
{
    Ok = 0,
    Warnung = 1,
    Kritisch = 2
}

public sealed class SecurityFinding
{
    public string Bereich { get; set; } = string.Empty;
    public string Beschreibung { get; set; } = string.Empty;
    public Severity Schweregrad { get; set; }
    public string Empfehlung { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public sealed class SecurityReport
{
    public string Anwendung { get; set; } = "BiesenbergerIT Endpoint Sicherheitscheck";
    public string Hersteller { get; set; } = "BiesenbergerIT";
    public DateTime ErstelltAm { get; set; } = DateTime.Now;
    public string Computername { get; set; } = Environment.MachineName;
    public string Benutzer { get; set; } = Environment.UserName;
    public int Risikowert { get; set; }
    public string Ergebnis { get; set; } = "OK";
    public ObservableCollection<SecurityFinding> Funde { get; set; } = new();
}

public sealed record ScanProgress(int Prozent, string Text);
