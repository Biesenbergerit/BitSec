using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace BiesenbergerIT.EndpointSicherheitscheck.Infrastructure;

public sealed class PowerShellRunner
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public async Task<CommandResult> RunAsync(string script, TimeSpan? timeout = null)
    {
        timeout ??= TimeSpan.FromSeconds(25);

        var startInfo = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(script);

        using var process = new Process { StartInfo = startInfo };
        using var cancellation = new CancellationTokenSource(timeout.Value);

        try
        {
            process.Start();

            var outputTask = process.StandardOutput.ReadToEndAsync();
            var errorTask = process.StandardError.ReadToEndAsync();

            await process.WaitForExitAsync(cancellation.Token);

            return new CommandResult(
                process.ExitCode,
                await outputTask,
                await errorTask,
                TimedOut: false);
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            return new CommandResult(-1, string.Empty, "Zeitüberschreitung bei der Windows-Abfrage.", TimedOut: true);
        }
        catch (Exception ex)
        {
            return new CommandResult(-1, string.Empty, ex.Message, TimedOut: false);
        }
    }

    public async Task<IReadOnlyList<T>> RunJsonArrayAsync<T>(string script, TimeSpan? timeout = null)
    {
        var result = await RunAsync(script, timeout);
        if (!result.Success || string.IsNullOrWhiteSpace(result.Output))
        {
            return Array.Empty<T>();
        }

        try
        {
            var json = NormalizeArrayJson(result.Output);
            var items = JsonSerializer.Deserialize<List<T>>(json, JsonOptions);
            return items is null ? Array.Empty<T>() : items;
        }
        catch
        {
            return Array.Empty<T>();
        }
    }

    public async Task<T?> RunJsonObjectAsync<T>(string script, TimeSpan? timeout = null)
    {
        var result = await RunAsync(script, timeout);
        if (!result.Success || string.IsNullOrWhiteSpace(result.Output))
        {
            return default;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(result.Output.Trim(), JsonOptions);
        }
        catch
        {
            return default;
        }
    }

    private static string NormalizeArrayJson(string output)
    {
        var trimmed = output.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || trimmed.Equals("null", StringComparison.OrdinalIgnoreCase))
        {
            return "[]";
        }

        return trimmed.StartsWith("[", StringComparison.Ordinal) ? trimmed : $"[{trimmed}]";
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Best effort: the scan continues and reports the timeout.
        }
    }
}

public sealed record CommandResult(int ExitCode, string Output, string Error, bool TimedOut)
{
    public bool Success => ExitCode == 0 && !TimedOut;
}
