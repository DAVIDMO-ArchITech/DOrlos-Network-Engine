using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;

namespace DOrlos.Network;

/// <summary>
/// Listens on this PC's network adapters with Packet Monitor (pktmon) and reports ARP packets and LLDP/CDP announcements as they are heard. Works on wired and Wi-Fi adapters.
/// pktmon is in Windows 10 from 1809, but its pcapng conversion and real-time view, which this class needs, arrived in
/// Windows 10 2004 (build 19041); older builds count as not available.
///
/// pktmon needs admin, but the app doesn't: a small script runs pktmon elevated (one Windows prompt), capturing in
/// short rounds to pcapng files that this class reads and deletes. Packet Monitor runs one capture at a time on the
/// whole PC, and the script replaces pktmon's packet filters (it removes them again when it stops).
/// </summary>
public sealed class PktMonListener : IAsyncDisposable
{
    public event Action<ArpSeen>? ArpHeard;
    public event Action<NeighborAnnouncement>? NeighborHeard;
    /// <summary>Plain-language progress and problems, for a status line.</summary>
    public event Action<string>? Status;

    private string? _folder;
    private Task? _reader;
    private CancellationTokenSource? _cts;
    private readonly HashSet<string> _seen = [];

    public bool IsRunning => _reader is { IsCompleted: false };

    /// <summary>The first Windows build whose pktmon has <c>etl2pcap</c> and real-time mode: Windows 10 2004.</summary>
    public const int MinimumBuild = 19041;

    /// <summary>pktmon.exe, or null when this Windows doesn't have it (or has one too old to convert captures).</summary>
    public static string? PktMonPath
    {
        get
        {
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, MinimumBuild)) return null;
            var p = Path.Combine(Environment.SystemDirectory, "pktmon.exe");
            return File.Exists(p) ? p : null;
        }
    }

    public static bool IsAvailable => PktMonPath != null;

    /// <summary>
    /// Starts listening. Shows the Windows admin prompt unless the app already runs as admin. Returns false (with a
    /// <see cref="Status"/> message) when pktmon is missing or the prompt was declined.
    /// </summary>
    /// <param name="roundSeconds">How often captured packets are handed over. LLDP repeats every 30 s and CDP every 60 s.</param>
    /// <param name="showWindow">Show pktmon's console window, so the user can watch it work.</param>
    public bool Start(int roundSeconds = 15, bool showWindow = false)
    {
        if (IsRunning) return true;
        if (PktMonPath is null) { Status?.Invoke("Listening needs Packet Monitor from Windows 10 version 2004 or later (or Windows 11)."); return false; }

        _folder = Path.Combine(Path.GetTempPath(), "DOrlos", "listen-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)));
        Directory.CreateDirectory(_folder);
        var script = Path.Combine(_folder, "listen.cmd");
        // cmd.exe misreads labels in files with bare LF line endings.
        File.WriteAllText(script, Script(Math.Clamp(roundSeconds, 5, 120), showWindow).ReplaceLineEndings("\r\n"));
        try
        {
            Process.Start(new ProcessStartInfo("cmd.exe", $"/c \"\"{script}\"\"")
            {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = _folder,
                WindowStyle = showWindow ? ProcessWindowStyle.Normal : ProcessWindowStyle.Hidden,
            });
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223)
        {
            Status?.Invoke("Listening needs admin rights, and the Windows prompt was declined.");
            TryDelete(_folder);
            return false;
        }
        _cts = new CancellationTokenSource();
        _reader = Task.Run(() => ReadLoopAsync(_folder, _cts.Token));
        Status?.Invoke("Listening for ARP, LLDP and CDP…");
        return true;
    }

    /// <summary>Stops pktmon, removes its filters, reads the last round and deletes the temporary files.</summary>
    public async Task StopAsync()
    {
        if (_folder is null) return;
        var folder = _folder;
        try { File.WriteAllText(Path.Combine(folder, "stop.flag"), ""); } catch (IOException) { }
        // The script finishes its current round (converting it takes a moment), then writes done.flag.
        for (int i = 0; i < 60 && !File.Exists(Path.Combine(folder, "done.flag")) && IsRunning; i++) await Task.Delay(500);
        _cts?.Cancel();
        if (_reader != null) try { await _reader; } catch (OperationCanceledException) { }
        ReadReadyFiles(folder);
        TryDelete(folder);
        _folder = null;
        Status?.Invoke("Stopped listening.");
    }

    public async ValueTask DisposeAsync() => await StopAsync();

    private async Task ReadLoopAsync(string folder, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            ReadReadyFiles(folder);
            var error = Path.Combine(folder, "error.txt");
            if (File.Exists(error))
            {
                string text = "";
                try { text = File.ReadAllText(error).Trim(); } catch (IOException) { }
                Status?.Invoke("Packet Monitor couldn't start" + (text.Length > 0 ? ": " + text : ".") +
                               " It runs one capture at a time; close any other pktmon capture and try again.");
                return;
            }
            if (File.Exists(Path.Combine(folder, "done.flag"))) { ReadReadyFiles(folder); return; }
            try { await Task.Delay(1000, ct); } catch (OperationCanceledException) { return; }
        }
    }

    private void ReadReadyFiles(string folder)
    {
        string[] files;
        try { files = Directory.GetFiles(folder, "*.pcapng"); } catch (IOException) { return; } catch (UnauthorizedAccessException) { return; }
        foreach (var file in files.Order())
        {
            byte[] data;
            try { data = File.ReadAllBytes(file); } catch (IOException) { continue; }
            foreach (var (link, frame) in Pcapng.Read(data))
            {
                if (link != Pcapng.LinkEthernet) continue;
                // pktmon can log a packet more than once (each edge of the adapter); report it once per round.
                var key = Convert.ToHexString(SHA1.HashData(frame));
                if (!_seen.Add(key)) continue;
                switch (Frames.Parse(frame))
                {
                    case ArpSeen a: ArpHeard?.Invoke(a); break;
                    case NeighborAnnouncement n: NeighborHeard?.Invoke(n); break;
                }
            }
            _seen.Clear();
            try { File.Delete(file); } catch (IOException) { }
        }
    }

    /// <summary>
    /// Opens a console that shows Packet Monitor's own live view of ARP, LLDP and CDP (admin prompt). For watching
    /// only: it can't run while <see cref="Start"/> is listening, because pktmon allows one capture at a time.
    /// </summary>
    public static bool OpenLiveView()
    {
        if (PktMonPath is null) return false;
        var cmd = "title Packet Monitor - ARP, LLDP, CDP (Ctrl+C to stop) & pktmon stop >nul 2>&1 & pktmon filter remove >nul & " + Filters +
                  " & pktmon start --capture --comp nics --pkt-size 0 --log-mode real-time & pktmon filter remove >nul";
        try
        {
            Process.Start(new ProcessStartInfo("cmd.exe", "/k " + cmd) { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (Win32Exception) { return false; }
    }

    private const string Filters =
        "pktmon filter add DOrlos-ARP -d ARP >nul & pktmon filter add DOrlos-LLDP -d 35020 >nul & pktmon filter add DOrlos-CDP -m 01-00-0C-CC-CC-CC >nul";

    private static string Script(int seconds, bool visible) => $"""
        @echo off
        cd /d "%~dp0"
        {(visible ? "title Packet Monitor - listening for ARP, LLDP and CDP (close the app's listener to stop)" : "")}
        pktmon stop >nul 2>&1
        pktmon filter remove >nul 2>&1
        {Filters.Replace(" & ", "\r\n")}
        set n=0
        :round
        if exist stop.flag goto done
        set /a n+=1
        pktmon start --capture --comp nics --pkt-size 0 --file-name round%n%.etl > start.txt 2>&1
        if errorlevel 1 (copy /y start.txt error.txt >nul & goto done)
        {(visible ? $"echo Round %n%: listening for {seconds} seconds..." : "")}
        for /l %%i in (1,1,{seconds}) do if not exist stop.flag ping -n 2 127.0.0.1 >nul
        pktmon stop >nul
        pktmon etl2pcap round%n%.etl --out round%n%.part >nul
        {(visible ? "pktmon etl2txt round%n%.etl --out round%n%.txt >nul & type round%n%.txt & del round%n%.txt" : "")}
        if exist round%n%.part ren round%n%.part round%n%.pcapng
        del round%n%.etl >nul 2>&1
        goto round
        :done
        pktmon stop >nul 2>&1
        pktmon filter remove >nul 2>&1
        echo done> done.flag
        """;

    private static void TryDelete(string folder)
    {
        try { Directory.Delete(folder, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
