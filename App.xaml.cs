using System.Security.Principal;
using System.Windows;

namespace BiesenbergerIT.EndpointSicherheitscheck;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        if (!IsAdministrator())
        {
            MessageBox.Show(
                "Der BiesenbergerIT Endpoint Sicherheitscheck muss als Administrator gestartet werden.",
                "Administratorrechte erforderlich",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);

            Shutdown(1);
            return;
        }

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }
}
