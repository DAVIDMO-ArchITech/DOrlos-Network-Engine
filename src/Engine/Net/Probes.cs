using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace DOrlos.Network;

public enum PortState { Open, Closed, Filtered }

// ═════════════════════════════════════════════════════════════════════════════
//  Ping
// ═════════════════════════════════════════════════════════════════════════════

public sealed record PingResult(int Sent, int Received, double? AvgMs, int? MinMs, int? MaxMs, int? Ttl)
{
    public double LossPercent => Sent == 0 ? 0 : 100.0 * (Sent - Received) / Sent;
}

public static partial class Pinger
{
    /// <param name="source">The local address to send from (0 = let Windows pick by route).</param>
    public static async Task<PingResult> PingAsync(uint ip, int count, int timeoutMs, CancellationToken ct, uint source = 0)
    {
        if (source != 0) return await Task.Run(() => PingFrom(source, ip, count, timeoutMs, ct), ct);
        var addr = IpUtil.ToIp(ip);
        var times = new List<long>();
        int? ttl = null;
        using var ping = new Ping();
        var data = new byte[32];
        for (int i = 0; i < count && !ct.IsCancellationRequested; i++)
        {
            try
            {
                var reply = await ping.SendPingAsync(addr, TimeSpan.FromMilliseconds(timeoutMs), data, new PingOptions(128, true), ct);
                if (reply.Status == IPStatus.Success)
                {
                    times.Add(reply.RoundtripTime);
                    ttl ??= reply.Options?.Ttl;
                }
            }
            catch (PingException) { }
            catch (OperationCanceledException) { throw; }
        }
        return Result(count, times, ttl);
    }

    private static PingResult Result(int count, List<long> times, int? ttl) => times.Count == 0
        ? new PingResult(count, 0, null, null, null, null)
        : new PingResult(count, times.Count, times.Average(), (int)times.Min(), (int)times.Max(), ttl);

    [LibraryImport("iphlpapi.dll")]
    private static partial nint IcmpCreateFile();

    [LibraryImport("iphlpapi.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IcmpCloseHandle(nint handle);

    [LibraryImport("iphlpapi.dll")]
    private static unsafe partial uint IcmpSendEcho2Ex(nint handle, nint evt, nint apcRoutine, nint apcContext, uint sourceAddress, uint destinationAddress,
                                                       byte* requestData, ushort requestSize, byte* requestOptions, byte* replyBuffer, uint replySize, uint timeout);

    /// <summary>
    /// Pings from a chosen local address, so a scan plan tied to an adapter really leaves through that adapter
    /// (System.Net.NetworkInformation.Ping can't choose its source). Blocks while waiting; call it off the UI thread.
    /// </summary>
    private static unsafe PingResult PingFrom(uint source, uint ip, int count, int timeoutMs, CancellationToken ct)
    {
        var times = new List<long>();
        int? ttl = null;
        nint h = IcmpCreateFile();
        if (h == -1 || h == 0) return Result(count, times, ttl);
        try
        {
            // IP_OPTION_INFORMATION (x64: 16 bytes): Ttl, Tos, Flags, OptionsSize, then a pointer. Flags 2 = don't fragment.
            byte* options = stackalloc byte[16];
            new Span<byte>(options, 16).Clear();
            options[0] = 128; options[2] = 2;
            byte* data = stackalloc byte[32];
            new Span<byte>(data, 32).Clear();
            const int replySize = 256;
            byte* reply = stackalloc byte[replySize];
            uint src = IpUtil.ToNetworkOrder(source), dst = IpUtil.ToNetworkOrder(ip);
            for (int i = 0; i < count && !ct.IsCancellationRequested; i++)
            {
                new Span<byte>(reply, replySize).Clear();
                uint n = IcmpSendEcho2Ex(h, 0, 0, 0, src, dst, data, 32, options, reply, replySize, (uint)Math.Max(1, timeoutMs));
                // ICMP_ECHO_REPLY (x64): Address @0, Status @4, RoundTripTime @8, DataSize @12, Data @16, Options @24 (Ttl first).
                if (n > 0 && *(uint*)(reply + 4) == 0 && *(uint*)reply == dst)
                {
                    times.Add(*(uint*)(reply + 8));
                    ttl ??= reply[24];
                }
            }
        }
        finally { IcmpCloseHandle(h); }
        ct.ThrowIfCancellationRequested();
        return Result(count, times, ttl);
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  TCP ports
// ═════════════════════════════════════════════════════════════════════════════

public static class PortScanner
{
    /// <summary>Caps sockets in flight across all agents so Windows never runs out of local ports.</summary>
    public static SemaphoreSlim GlobalSockets { get; set; } = new(1500);

    /// <param name="source">The local address to connect from (0 = let Windows pick by route).</param>
    public static async Task<PortState> ProbeAsync(uint ip, int port, int timeoutMs, CancellationToken ct, uint source = 0)
    {
        var sockets = GlobalSockets; // release the same gate we took, even if a new scan swaps it meanwhile
        await sockets.WaitAsync(ct);
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            s.LingerState = new LingerOption(true, 0); // close with RST: no TIME_WAIT pile-up on big scans
            if (source != 0)
            {
                try { s.Bind(new IPEndPoint(IpUtil.ToIp(source), 0)); }
                catch (SocketException) { return PortState.Filtered; } // the adapter lost that address mid-scan
            }
            try { s.SetSocketOption(SocketOptionLevel.Tcp, (SocketOptionName)14 /* TCP_MAXRTMS */, timeoutMs); } catch { }
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            try
            {
                await s.ConnectAsync(new IPEndPoint(IpUtil.ToIp(ip), port), cts.Token);
                return PortState.Open;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused) { return PortState.Closed; }
            catch (SocketException) { return PortState.Filtered; }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return PortState.Filtered; }
        }
        finally { sockets.Release(); }
    }

    /// <summary>Scans the ports with up to <paramref name="parallel"/> connections at once to this host.</summary>
    public static async Task<(List<int> Open, List<int> Closed, List<int> Filtered)> ScanAsync(uint ip, IReadOnlyList<int> ports, int timeoutMs, int parallel, CancellationToken ct, uint source = 0)
    {
        var open = new List<int>(); var closed = new List<int>(); var filtered = new List<int>();
        var gate = new Lock();
        await Parallel.ForEachAsync(ports, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, parallel), CancellationToken = ct }, async (port, token) =>
        {
            var st = await ProbeAsync(ip, port, timeoutMs, token, source);
            lock (gate) (st == PortState.Open ? open : st == PortState.Closed ? closed : filtered).Add(port);
        });
        open.Sort(); closed.Sort(); filtered.Sort();
        return (open, closed, filtered);
    }

    /// <summary>"21-23, 80, 443, 8000-8100" → sorted unique port list.</summary>
    public static List<int> ParsePorts(string spec, out string? error)
    {
        error = null;
        var set = new SortedSet<int>();
        foreach (var part in spec.Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            var m = Regex.Match(part, @"^(\d+)(?:-(\d+))?$");
            if (!m.Success) { error = $"“{part}” isn't a port or port range"; continue; }
            int a = int.Parse(m.Groups[1].Value), b = m.Groups[2].Success ? int.Parse(m.Groups[2].Value) : a;
            if (a > b) (a, b) = (b, a);
            if (a < 1 || b > 65535) { error = $"“{part}”: ports go from 1 to 65535"; continue; }
            for (int p = a; p <= b; p++) set.Add(p);
        }
        return set.ToList();
    }

    public static string FormatPorts(IEnumerable<int> ports)
    {
        var list = ports.Distinct().OrderBy(p => p).ToList();
        var parts = new List<string>();
        for (int i = 0; i < list.Count;)
        {
            int j = i;
            while (j + 1 < list.Count && list[j + 1] == list[j] + 1) j++;
            parts.Add(j - i >= 2 ? $"{list[i]}-{list[j]}" : string.Join(",", list.Skip(i).Take(j - i + 1)));
            i = j + 1;
        }
        return string.Join(",", parts);
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Service banners
// ═════════════════════════════════════════════════════════════════════════════

/// <summary>
/// Reads the greeting many services send as soon as you connect (SSH, FTP, SMTP, POP3, IMAP, Telnet, VNC, MySQL),
/// which names the software and version, e.g. "SSH-2.0-OpenSSH_9.6" or "220 FileZilla Server 1.8".
/// </summary>
public static class Banners
{
    /// <summary>Ports whose services greet first, from the engine's "probe-greeting" list.</summary>
    public static readonly int[] Ports = PortLists.Greeting.Numbers();

    public static async Task<string?> GrabAsync(uint ip, int port, int timeoutMs, CancellationToken ct)
    {
        if (port is 465 or 993 or 995 or 1883) return null; // TLS / binary protocols: no plain-text greeting
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            await tcp.ConnectAsync(IpUtil.ToIp(ip), port, cts.Token);
            var stream = tcp.GetStream();
            var buf = new byte[512];
            int n = await stream.ReadAsync(buf, cts.Token);
            if (n <= 0) return null;
            if (port == 3306 && n > 5) // MySQL handshake: protocol byte then NUL-terminated version
            {
                int end = Array.IndexOf(buf, (byte)0, 5);
                return end > 5 ? "MySQL " + System.Text.Encoding.ASCII.GetString(buf, 5, end - 5) : null;
            }
            var text = System.Text.Encoding.ASCII.GetString(buf, 0, n);
            if (port == 23) text = new string(text.Where(c => c >= 0x20 && c < 0x7F || c == '\n').ToArray()); // strip Telnet negotiation
            var line = text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.Length > 2);
            if (line == null) return null;
            line = new string(line.Where(c => c >= 0x20 && c < 0x7F).ToArray());
            return line.Length > 120 ? line[..120] : line;
        }
        catch { return null; }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Web servers
// ═════════════════════════════════════════════════════════════════════════════

public sealed record WebInfo(string Url, int Status, string? Server, string? Title, string? CertSubject, string? Realm);

public sealed class WebProbe : IDisposable
{
    private static readonly HttpRequestOptionsKey<string> CertKey = new("cert");
    private readonly HttpClient _http;

    public WebProbe(int timeoutMs)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromMilliseconds(timeoutMs),
            PooledConnectionLifetime = TimeSpan.FromSeconds(5),
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 3,
            AutomaticDecompression = DecompressionMethods.All,
            UseCookies = false,
            UseProxy = false,
            SslOptions = { RemoteCertificateValidationCallback = static (_, _, _, _) => true },
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(timeoutMs * 2) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) DOrlosMultiNetScanner/1.0");
    }

    public async Task<WebInfo?> ProbeAsync(uint ip, int port, bool https, CancellationToken ct)
    {
        var url = $"{(https ? "https" : "http")}://{IpUtil.ToText(ip)}{(port == (https ? 443 : 80) ? "" : $":{port}")}/";
        // HttpClient's timeout stops at the headers when reading them first: one deadline covers the page as well, so a
        // device that trickles its page out (or never ends it) can't hold the scan of this address.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(_http.Timeout);
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            using var res = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            string? server = res.Headers.Server.Count > 0 ? res.Headers.Server.ToString() : null;
            if (server == null && res.Headers.TryGetValues("X-Powered-By", out var pb)) server = string.Join(" ", pb);
            string? realm = null;
            if (res.Headers.WwwAuthenticate.Count > 0)
            {
                var m = Regex.Match(res.Headers.WwwAuthenticate.ToString(), "realm=\"([^\"]*)\"", RegexOptions.IgnoreCase);
                if (m.Success) realm = m.Groups[1].Value;
            }
            string? title = null;
            var stream = await res.Content.ReadAsStreamAsync(deadline.Token);
            var buf = new byte[48 * 1024];
            int total = 0, n;
            while (total < buf.Length && (n = await stream.ReadAsync(buf.AsMemory(total), deadline.Token)) > 0) total += n;
            var html = System.Text.Encoding.UTF8.GetString(buf, 0, total);
            var t = Regex.Match(html, @"<title[^>]*>\s*(.*?)\s*</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
            if (t.Success) title = WebUtility.HtmlDecode(Regex.Replace(t.Groups[1].Value, @"\s+", " ")).Trim();
            if (string.IsNullOrEmpty(title)) title = null;
            string? cert = null;
            if (https) cert = await CertSubjectAsync(ip, port, ct);
            return new WebInfo(res.RequestMessage?.RequestUri?.ToString() ?? url, (int)res.StatusCode, server, title, cert, realm);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            return null; // not a web server, refused, timed out or spoke something else
        }
    }

    /// <summary>Reads the TLS certificate's subject (often the device model or host name).</summary>
    private static async Task<string?> CertSubjectAsync(uint ip, int port, CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(2500);
            await tcp.ConnectAsync(IpUtil.ToIp(ip), port, cts.Token);
            using var ssl = new System.Net.Security.SslStream(tcp.GetStream(), false, static (_, _, _, _) => true);
            await ssl.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions { TargetHost = IpUtil.ToText(ip) }, cts.Token);
            var subj = ssl.RemoteCertificate?.Subject;
            if (subj == null) return null;
            var cn = Regex.Match(subj, @"CN=([^,]+)");
            return cn.Success ? cn.Groups[1].Value.Trim() : subj;
        }
        catch { return null; }
    }

    public void Dispose() => _http.Dispose();
}

// ═════════════════════════════════════════════════════════════════════════════
//  Windows shared folders
// ═════════════════════════════════════════════════════════════════════════════

public static partial class SmbShares
{
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetShareEnum(string server, int level, out nint buf, int prefMaxLen, out int entriesRead, out int totalEntries, ref int resume);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(nint buf);

    /// <summary>Lists visible shared folders and printers (hidden "$" admin shares are skipped unless asked).</summary>
    public static List<string> List(string server, bool includeHidden)
    {
        var list = new List<string>();
        int resume = 0;
        int rc = NetShareEnum(@"\\" + server, 1, out var buf, -1, out int read, out _, ref resume);
        if (rc != 0 || buf == 0) return list;
        try
        {
            int size = IntPtr.Size == 8 ? 24 : 12;
            for (int i = 0; i < read; i++)
            {
                nint row = buf + i * size;
                string? name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(row));
                uint type = (uint)Marshal.ReadInt32(row, IntPtr.Size);
                if (string.IsNullOrEmpty(name)) continue;
                bool special = (type & 0x80000000) != 0 || name.EndsWith('$');
                uint kind = type & 0xFF;
                if (kind == 3 /* IPC */ || (special && !includeHidden)) continue;
                list.Add(kind == 1 ? $"{name} (printer)" : name);
            }
        }
        finally { NetApiBufferFree(buf); }
        return list;
    }

    public static async Task<List<string>> ListAsync(uint ip, bool includeHidden, int timeoutMs, CancellationToken ct)
    {
        var task = Task.Run(() => List(IpUtil.ToText(ip), includeHidden), CancellationToken.None);
        try { return await task.WaitAsync(TimeSpan.FromMilliseconds(timeoutMs), ct); }
        catch (TimeoutException) { return []; }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  UPnP / SSDP
// ═════════════════════════════════════════════════════════════════════════════

public sealed record UpnpInfo(string? FriendlyName, string? Manufacturer, string? Model, string? ModelNumber, string? DeviceType, string? Server, string? Location);

/// <summary>
/// UPnP discovery: routers, smart TVs, media players, printers, NAS boxes, cameras and game consoles announce
/// their name, maker and model. Listens for answers to one multicast search and also asks each host directly.
/// </summary>
public sealed class Ssdp : IDisposable
{
    private readonly Dictionary<uint, (string? Location, string? Server)> _seen = new();
    private readonly Dictionary<uint, Task<UpnpInfo?>> _described = new();
    private readonly Lock _gate = new();
    private readonly HttpClient _http = new(new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(2) }) { Timeout = TimeSpan.FromSeconds(3) };
    private readonly List<UdpClient> _sockets = new();
    private readonly CancellationTokenSource _cts = new();

    private const string Search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";

    /// <summary>Starts listening and sends one multicast search out of every local adapter.</summary>
    public void Start(IEnumerable<LocalNetwork> networks)
    {
        foreach (var n in networks.DistinctBy(n => n.Address))
        {
            try
            {
                var udp = new UdpClient(new IPEndPoint(IpUtil.ToIp(n.Address), 0));
                udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 2);
                _sockets.Add(udp);
                _ = ListenAsync(udp, _cts.Token);
                var bytes = System.Text.Encoding.ASCII.GetBytes(Search);
                _ = udp.SendAsync(bytes, new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900));
            }
            catch (SocketException) { }
        }
    }

    private async Task ListenAsync(UdpClient udp, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var res = await udp.ReceiveAsync(ct);
                Record(IpUtil.ToUInt(res.RemoteEndPoint.Address), System.Text.Encoding.ASCII.GetString(res.Buffer));
            }
        }
        catch { /* socket closed */ }
    }

    private void Record(uint ip, string response)
    {
        string? Header(string name)
        {
            var m = Regex.Match(response, $@"^{name}:\s*(.+?)\s*$", RegexOptions.IgnoreCase | RegexOptions.Multiline);
            return m.Success ? m.Groups[1].Value : null;
        }
        var loc = Header("LOCATION");
        var server = Header("SERVER");
        lock (_gate)
        {
            if (!_seen.TryGetValue(ip, out var old) || (old.Location == null && loc != null))
                _seen[ip] = (loc, server ?? old.Server);
        }
    }

    /// <summary>Asks one host directly (works across routers, where multicast doesn't reach).</summary>
    public async Task UnicastSearchAsync(uint ip, int timeoutMs, CancellationToken ct)
    {
        lock (_gate) if (_seen.ContainsKey(ip)) return;
        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);
            var msg = Search.Replace("239.255.255.250:1900", $"{IpUtil.ToText(ip)}:1900").Replace("MX: 2\r\n", "");
            await udp.SendAsync(System.Text.Encoding.ASCII.GetBytes(msg), new IPEndPoint(IpUtil.ToIp(ip), 1900), cts.Token);
            var res = await udp.ReceiveAsync(cts.Token);
            Record(ip, System.Text.Encoding.ASCII.GetString(res.Buffer));
        }
        catch { }
    }

    /// <summary>Fetches and caches the device description for a host that answered.</summary>
    public Task<UpnpInfo?> DescribeAsync(uint ip, CancellationToken ct)
    {
        lock (_gate)
        {
            if (!_seen.TryGetValue(ip, out var s)) return Task.FromResult<UpnpInfo?>(null);
            if (!_described.TryGetValue(ip, out var t)) _described[ip] = t = FetchAsync(ip, s.Location, s.Server, ct);
            return t;
        }
    }

    private async Task<UpnpInfo?> FetchAsync(uint ip, string? location, string? server, CancellationToken ct)
    {
        if (location == null || !Uri.TryCreate(location, UriKind.Absolute, out var uri)) return new UpnpInfo(null, null, null, null, null, server, location);
        // Only follow descriptions that live on the device itself.
        if (!IPAddress.TryParse(uri.Host, out var host) || host.AddressFamily != AddressFamily.InterNetwork || IpUtil.ToUInt(host) != ip)
            return new UpnpInfo(null, null, null, null, null, server, location);
        try
        {
            var xml = await _http.GetStringAsync(uri, ct);
            var doc = XDocument.Parse(xml);
            var dev = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "device");
            string? V(string n) => dev?.Elements().FirstOrDefault(e => e.Name.LocalName == n)?.Value.Trim() is { Length: > 0 } v ? v : null;
            return new UpnpInfo(V("friendlyName"), V("manufacturer"), V("modelName"), V("modelNumber"), V("deviceType"), server, location);
        }
        catch { return new UpnpInfo(null, null, null, null, null, server, location); }
    }

    public void Dispose()
    {
        _cts.Cancel();
        foreach (var s in _sockets) s.Dispose();
        _http.Dispose();
    }
}
