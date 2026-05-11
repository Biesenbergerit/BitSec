using System.Diagnostics;
using System.Windows;
using System.Windows.Media;
using BiesenbergerIT.EndpointSicherheitscheck.Models;
using BiesenbergerIT.EndpointSicherheitscheck.Services;

namespace BiesenbergerIT.EndpointSicherheitscheck;

public partial class MainWindow : Window
{
    private readonly EndpointSecurityScanner _scanner = new();
    private SecurityReport? _currentReport;

    public MainWindow()
    {
        InitializeComponent();
    }

    private async void StartButton_Click(object sender, RoutedEventArgs e)
    {
        SetBusy(true);
        ResetSummary();

        try
        {
            var progress = new Progress<ScanProgress>(UpdateProgress);
            _currentReport = await _scanner.ScanAsync(progress);

            FindingsGrid.ItemsSource = _currentReport.Funde;
            UpdateSummary(_currentReport);
            SetExportButtonsEnabled(true);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                $"Die Prüfung konnte nicht abgeschlossen werden.\n\n{ex.Message}",
                "Fehler bei der Prüfung",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void ExportJsonButton_Click(object sender, RoutedEventArgs e)
    {
        Export(report => ReportExporter.ExportJson(report), "JSON Bericht wurde exportiert.");
    }

    private void ExportCsvButton_Click(object sender, RoutedEventArgs e)
    {
        Export(report => ReportExporter.ExportCsv(report), "CSV Bericht wurde exportiert.");
    }

    private void ExportHtmlButton_Click(object sender, RoutedEventArgs e)
    {
        Export(report => ReportExporter.ExportHtml(report), "HTML Bericht wurde exportiert.");
    }

    private void OpenHtmlButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentReport is null)
        {
            return;
        }

        try
        {
            var path = ReportExporter.ExportHtml(_currentReport);
            Process.Start(new ProcessStartInfo
            {
                FileName = path,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                $"Der HTML Bericht konnte nicht geöffnet werden.\n\n{ex.Message}",
                "Öffnen fehlgeschlagen",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void Export(Func<SecurityReport, string> exporter, string message)
    {
        if (_currentReport is null)
        {
            return;
        }

        try
        {
            var path = exporter(_currentReport);
            MessageBox.Show(
                $"{message}\n\n{path}",
                "Export abgeschlossen",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                $"Der Bericht konnte nicht exportiert werden.\n\n{ex.Message}",
                "Export fehlgeschlagen",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
    }

    private void UpdateProgress(ScanProgress progress)
    {
        ScanProgressBar.Value = progress.Prozent;
        ProgressText.Text = progress.Text;
    }

    private void ResetSummary()
    {
        _currentReport = null;
        FindingsGrid.ItemsSource = null;
        ScanProgressBar.Value = 0;
        ProgressText.Text = "Prüfung läuft...";
        ResultText.Text = "Läuft";
        ResultLight.Fill = BrushFromResult(null);
        RiskScoreText.Text = "0 / 100";
        CriticalCountText.Text = "0";
        WarningCountText.Text = "0";
        SetExportButtonsEnabled(false);
    }

    private void UpdateSummary(SecurityReport report)
    {
        ResultText.Text = report.Ergebnis;
        ResultLight.Fill = BrushFromResult(report.Ergebnis);
        RiskScoreText.Text = $"{report.Risikowert} / 100";
        CriticalCountText.Text = report.Funde.Count(finding => finding.Schweregrad == Severity.Kritisch).ToString();
        WarningCountText.Text = report.Funde.Count(finding => finding.Schweregrad == Severity.Warnung).ToString();
        ProgressText.Text = $"Prüfung abgeschlossen: {report.Funde.Count} Punkte bewertet.";
    }

    private void SetBusy(bool busy)
    {
        StartButton.IsEnabled = !busy;
        Cursor = busy ? System.Windows.Input.Cursors.Wait : null;
    }

    private void SetExportButtonsEnabled(bool enabled)
    {
        ExportJsonButton.IsEnabled = enabled;
        ExportCsvButton.IsEnabled = enabled;
        ExportHtmlButton.IsEnabled = enabled;
        OpenHtmlButton.IsEnabled = enabled;
    }

    private static Brush BrushFromResult(string? result)
    {
        return result switch
        {
            "OK" => new SolidColorBrush(Color.FromRgb(24, 128, 78)),
            "Warnung" => new SolidColorBrush(Color.FromRgb(176, 112, 0)),
            "Kritisch" => new SolidColorBrush(Color.FromRgb(190, 49, 45)),
            _ => new SolidColorBrush(Color.FromRgb(129, 145, 154))
        };
    }
}
