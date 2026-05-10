using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using BiesenbergerIT.EndpointSicherheitscheck.Models;

namespace BiesenbergerIT.EndpointSicherheitscheck.Services;

public static class ReportExporter
{
    public const string DefaultReportDirectory = @"C:\ProgramData\BiesenbergerIT\EndpointSicherheitscheck";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static string ExportJson(SecurityReport report)
    {
        EnsureDirectory();
        var path = Path.Combine(DefaultReportDirectory, "report.json");
        File.WriteAllText(path, JsonSerializer.Serialize(report, JsonOptions), Encoding.UTF8);
        return path;
    }

    public static string ExportCsv(SecurityReport report)
    {
        EnsureDirectory();
        var path = Path.Combine(DefaultReportDirectory, "report.csv");
        var builder = new StringBuilder();
        builder.AppendLine("Bereich;Schweregrad;Beschreibung;Empfehlung;Details");

        foreach (var finding in report.Funde)
        {
            builder.AppendLine(string.Join(';',
                Csv(finding.Bereich),
                Csv(finding.Schweregrad.ToString()),
                Csv(finding.Beschreibung),
                Csv(finding.Empfehlung),
                Csv(finding.Details)));
        }

        File.WriteAllText(path, builder.ToString(), Encoding.UTF8);
        return path;
    }

    public static string ExportHtml(SecurityReport report)
    {
        EnsureDirectory();
        var path = Path.Combine(DefaultReportDirectory, "report.html");
        File.WriteAllText(path, BuildHtml(report), Encoding.UTF8);
        return path;
    }

    public static void ExportAll(SecurityReport report)
    {
        ExportJson(report);
        ExportCsv(report);
        ExportHtml(report);
    }

    private static void EnsureDirectory()
    {
        Directory.CreateDirectory(DefaultReportDirectory);
    }

    private static string Csv(string value)
    {
        return "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }

    private static string BuildHtml(SecurityReport report)
    {
        var rows = string.Join(Environment.NewLine, report.Funde.Select(finding =>
            $"""
            <tr>
                <td>{Html(finding.Bereich)}</td>
                <td><span class="badge {CssClass(finding.Schweregrad)}">{Html(finding.Schweregrad.ToString())}</span></td>
                <td>{Html(finding.Beschreibung)}</td>
                <td>{Html(finding.Empfehlung)}</td>
                <td>{Html(finding.Details)}</td>
            </tr>
            """));

        return $$"""
        <!doctype html>
        <html lang="de">
        <head>
            <meta charset="utf-8">
            <title>BiesenbergerIT Endpoint Sicherheitscheck</title>
            <style>
                :root {
                    color-scheme: light;
                    --ink: #18242c;
                    --muted: #5f6f7a;
                    --line: #d7e0e7;
                    --ok: #177d4b;
                    --warn: #a86f00;
                    --critical: #b42318;
                    --panel: #ffffff;
                    --page: #f4f7f8;
                }
                * { box-sizing: border-box; }
                body { margin: 0; background: var(--page); color: var(--ink); font: 14px/1.45 "Segoe UI", Arial, sans-serif; }
                header { background: #19252e; color: white; padding: 28px 36px; }
                header .brand { font-size: 13px; letter-spacing: .08em; text-transform: uppercase; opacity: .82; }
                h1 { margin: 8px 0 6px; font-size: 30px; font-weight: 700; }
                main { padding: 28px 36px 40px; }
                .summary { display: grid; grid-template-columns: repeat(4, minmax(140px, 1fr)); gap: 14px; margin-bottom: 24px; }
                .tile { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 16px; }
                .label { color: var(--muted); font-size: 12px; text-transform: uppercase; }
                .value { font-size: 22px; font-weight: 700; margin-top: 4px; }
                table { width: 100%; border-collapse: collapse; background: white; border: 1px solid var(--line); }
                th, td { padding: 11px 12px; border-bottom: 1px solid var(--line); vertical-align: top; text-align: left; }
                th { background: #edf3f5; font-size: 12px; text-transform: uppercase; color: #40515c; }
                .badge { display: inline-block; min-width: 74px; border-radius: 999px; padding: 4px 9px; color: white; font-size: 12px; text-align: center; }
                .ok { background: var(--ok); }
                .warnung { background: var(--warn); }
                .kritisch { background: var(--critical); }
            </style>
        </head>
        <body>
            <header>
                <div class="brand">BiesenbergerIT</div>
                <h1>Endpoint Sicherheitscheck</h1>
                <div>Einmalige lokale Prüfung ohne Bereinigung, ohne externe Datenübertragung.</div>
            </header>
            <main>
                <section class="summary">
                    <div class="tile"><div class="label">Ergebnis</div><div class="value">{{Html(report.Ergebnis)}}</div></div>
                    <div class="tile"><div class="label">Risikowert</div><div class="value">{{report.Risikowert}} / 100</div></div>
                    <div class="tile"><div class="label">Computer</div><div class="value">{{Html(report.Computername)}}</div></div>
                    <div class="tile"><div class="label">Erstellt</div><div class="value">{{Html(report.ErstelltAm.ToString("g", CultureInfo.CurrentCulture))}}</div></div>
                </section>
                <table>
                    <thead>
                        <tr>
                            <th>Bereich</th>
                            <th>Schweregrad</th>
                            <th>Beschreibung</th>
                            <th>Empfehlung</th>
                            <th>Details</th>
                        </tr>
                    </thead>
                    <tbody>
                        {{rows}}
                    </tbody>
                </table>
            </main>
        </body>
        </html>
        """;
    }

    private static string Html(string? value)
    {
        return WebUtility.HtmlEncode(value ?? string.Empty);
    }

    private static string CssClass(Severity severity)
    {
        return severity switch
        {
            Severity.Ok => "ok",
            Severity.Warnung => "warnung",
            Severity.Kritisch => "kritisch",
            _ => "ok"
        };
    }
}
