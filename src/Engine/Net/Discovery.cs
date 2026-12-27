using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace DOrlos.Network;

/// <summary>What a device said about itself through one discovery protocol or device-specific probe.</summary>
public sealed record DiscoveryInfo(string Source, string? Name = null, string? Model = null, string? Maker = null,
    string? Firmware = null, string? Serial = null, string? Kind = null, string? Detail = null)
{
    /// <summary>Maker + model, without repeating the maker.</summary>
    public string? MakerModel => Model is null ? Maker : Maker is null || Model.StartsWith(Maker, StringComparison.OrdinalIgnoreCase) ? Model : $"{Maker} {Model}";
}

/// <summary>
/// Network-wide discovery listeners: one request out (multicast or broadcast), answers collected by IP address while
/// a scan runs. WS-Discovery (Windows PCs, printers, ONVIF cameras), MikroTik MNDP and Ubiquiti discovery.
/// </summary>
public sealed class DiscoveryListener : IDisposable
{
    private readonly ConcurrentDictionary<uint, ConcurrentDictionary<string, DiscoveryInfo>> _found = new();
    private readonly List<UdpClient> _sockets = [];
    private readonly CancellationTokenSource _cts = new();

    /// <summary>Everything heard from one address so far.</summary>
    public IReadOnlyList<DiscoveryInfo> For(uint ip) => _found.TryGetValue(ip, out var d) ? [.. d.Values] : [];

    public int Count => _found.Count;

    /// <summary>Sends the discovery requests from each adapter and listens for answers until disposed.</summary>
    public void Start(IEnumerable<LocalNetwork> networks)
    {
        foreach (var net in networks)
        {
            var local = IpUtil.ToIp(net.Address);
            uint broadcast = net.Address | ~IpUtil.MaskFromPrefix(net.Prefix);
            Open(local, 0, s =>
            {
                s.Send(WsProbe(), new IPEndPoint(IPAddress.Parse("239.255.255.250"), 3702));
                s.Send([0, 0, 0, 0], new IPEndPoint(IpUtil.ToIp(broadcast), 5678));     // MikroTik: any 4 bytes ask for MNDP
                s.Send([1, 0, 0, 0], new IPEndPoint(IpUtil.ToIp(broadcast), 10001));    // Ubiquiti discovery v1
            });
        }
        // No fixed listening port (such as 5678 for MikroTik's own announcements): binding one makes Windows Firewall
        // ask the user. Every protocol here answers our request on the port we sent it from.
    }

    /// <summary>Asks one address directly (Ubiquiti and MikroTik answer unicast too; useful across routed subnets).</summary>
    public void AskDirect(uint ip)
    {
        if (_sockets.Count == 0) return;
        var s = _sockets[0];
        try
        {
            s.Send([1, 0, 0, 0], new IPEndPoint(IpUtil.ToIp(ip), 10001));
            s.Send([0, 0, 0, 0], new IPEndPoint(IpUtil.ToIp(ip), 5678));
        }
        catch (SocketException) { }
    }

    private void Open(IPAddress local, int port, Action<UdpClient>? send)
    {
        var s = new UdpClient(AddressFamily.InterNetwork);
        s.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        s.EnableBroadcast = true;
        s.Client.Bind(new IPEndPoint(local, port));
        _sockets.Add(s);
        _ = ReceiveAsync(s, _cts.Token);
        try { send?.Invoke(s); } catch (SocketException) { }
    }

    private async Task ReceiveAsync(UdpClient s, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult r;
            try { r = await s.ReceiveAsync(ct); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            DiscoveryInfo? info = r.RemoteEndPoint.Port switch
            {
                3702 => ParseWsDiscovery(r.Buffer),
                5678 => ParseMndp(r.Buffer),
                10001 => ParseUbiquiti(r.Buffer),
                _ => null,
            };
            if (info is null) continue;
            uint ip = IpUtil.ToUInt(r.RemoteEndPoint.Address);
            _found.GetOrAdd(ip, _ => new())[info.Source] = info;
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        foreach (var s in _sockets) s.Dispose();
    }

    // ── WS-Discovery ──

    private static byte[] WsProbe() => Encoding.UTF8.GetBytes($"""
        <?xml version="1.0" encoding="utf-8"?>
        <soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
        <soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:{Guid.NewGuid()}</wsa:MessageID></soap:Header>
        <soap:Body><wsd:Probe/></soap:Body></soap:Envelope>
        """);

    public static DiscoveryInfo? ParseWsDiscovery(byte[] data)
    {
        XDocument doc;
        try { doc = XDocument.Parse(Encoding.UTF8.GetString(data)); } catch (Exception) { return null; }
        string Text(string local) => string.Join(" ", doc.Descendants().Where(e => e.Name.LocalName == local).Select(e => e.Value.Trim()));
        var types = Text("Types");
        var scopes = Text("Scopes").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (types.Length == 0 && scopes.Length == 0) return null;
        string? Scope(string key) => scopes.Where(s => s.StartsWith("onvif://www.onvif.org/" + key + "/", StringComparison.OrdinalIgnoreCase))
            .Select(s => Uri.UnescapeDataString(s[(s.IndexOf(key + "/", StringComparison.OrdinalIgnoreCase) + key.Length + 1)..])).FirstOrDefault();
        string kind = types.Contains("NetworkVideoTransmitter") || scopes.Any(s => s.Contains("onvif.org/type/video_encoder") || s.Contains("onvif.org/type/Network_Video_Transmitter")) ? "camera"
            : types.Contains("NetworkVideoDisplay") || types.Contains("NetworkVideoStorage") ? "recorder"
            : types.Contains("Print", StringComparison.OrdinalIgnoreCase) ? "printer"
            : types.Contains("Scan", StringComparison.OrdinalIgnoreCase) ? "scanner"
            : types.Contains("Computer") || types.Contains("pub:Computer") ? "computer"
            : "device";
        return new DiscoveryInfo(kind is "camera" or "recorder" ? "ONVIF" : "WS-Discovery", Scope("name"), Scope("hardware"), Scope("mfr") ?? Scope("manufacturer"),
            Kind: kind, Detail: Scope("location"));
    }

    // ── MikroTik Neighbor Discovery Protocol ──

    public static DiscoveryInfo? ParseMndp(byte[] b)
    {
        if (b.Length < 8) return null;
        string? identity = null, version = null, platform = null, board = null, iface = null;
        int pos = 4;
        while (pos + 4 <= b.Length)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(pos)), len = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(pos + 2));
            pos += 4;
            if (pos + len > b.Length) break;
            var v = Encoding.UTF8.GetString(b, pos, len).Trim('\0');
            pos += len;
            switch (type) { case 5: identity = v; break; case 7: version = v; break; case 8: platform = v; break; case 12: board = v; break; case 16: iface = v; break; }
        }
        if (identity is null && board is null) return null;
        return new DiscoveryInfo("MikroTik", identity, board, platform ?? "MikroTik", version, Kind: "router", Detail: iface is null ? null : $"seen on {iface}");
    }

    // ── Ubiquiti discovery (v1) ──

    public static DiscoveryInfo? ParseUbiquiti(byte[] b)
    {
        if (b.Length < 4 || b[0] != 1 || b[1] != 0) return null;   // a reply has version 1, command 0 (our own request is 4 bytes)
        int end = Math.Min(b.Length, 4 + BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(2)));
        if (end <= 4) return null;
        string? name = null, model = null, shortModel = null, firmware = null;
        int pos = 4;
        while (pos + 3 <= end)
        {
            int type = b[pos], len = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(pos + 1));
            pos += 3;
            if (pos + len > end) break;
            string S() => Encoding.UTF8.GetString(b, pos, len).Trim('\0');
            switch (type) { case 0x03: firmware = S(); break; case 0x0B: name = S(); break; case 0x0C: shortModel = S(); break; case 0x14: model = S(); break; }
            pos += len;
        }
        if (name is null && model is null && shortModel is null) return null;
        return new DiscoveryInfo("Ubiquiti", name, model ?? shortModel, "Ubiquiti", firmware, Kind: "network");
    }
}

/// <summary>Per-device probes: LLMNR names, the model endpoints of Chromecast, AirPlay, Roku and IPP printers, and the
/// no-login "about" answers in <see cref="OpenInfo"/> (Hue, Shelly, QNAP, iLO, Redfish, UniFi, VMware, NUT).</summary>
public static class DeviceProbes
{
    /// <summary>The ports that make a probe worth trying.</summary>
    public static readonly int[] Ports = PortLists.DeviceServices.Numbers();

    /// <summary>Runs every probe that fits the device's open ports. Each one gives up quickly.</summary>
    public static async Task<List<DiscoveryInfo>> ProbeAsync(uint ip, IReadOnlyCollection<int> openPorts, HttpClient http, int timeoutMs, CancellationToken ct)
    {
        var tasks = new List<Task<DiscoveryInfo?>>();
        if (openPorts.Contains(8008)) tasks.Add(Cast(ip, http, ct));
        if (openPorts.Contains(7000)) tasks.Add(AirPlay(ip, http, ct));
        if (openPorts.Contains(8060)) tasks.Add(Roku(ip, http, ct));
        if (openPorts.Contains(631)) tasks.Add(Ipp(ip, http, ct));
        tasks.Add(LlmnrNameAsync(ip, timeoutMs, ct));
        var open = OpenInfo.AskAsync(ip, openPorts, http, ct);
        var all = await Task.WhenAll(tasks);
        return all.OfType<DiscoveryInfo>().Concat(await open).ToList();
    }

    private static async Task<string?> Get(HttpClient http, string url, CancellationToken ct)
    {
        try
        {
            using var res = await http.GetAsync(url, ct);
            return res.IsSuccessStatusCode ? await res.Content.ReadAsStringAsync(ct) : null;
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested) { return null; }
    }

    private static async Task<DiscoveryInfo?> Cast(uint ip, HttpClient http, CancellationToken ct)
    {
        var json = await Get(http, $"http://{IpUtil.ToText(ip)}:8008/setup/eureka_info?options=detail", ct);
        if (json is null) return null;
        try
        {
            using var d = JsonDocument.Parse(json);
            var r = d.RootElement;
            string? S(JsonElement e, string k) => e.ValueKind == JsonValueKind.Object && e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var info = r.TryGetProperty("device_info", out var di) ? di : default;
            return new DiscoveryInfo("Google Cast", S(r, "name"), S(info, "model_name") ?? S(r, "model_name"), S(info, "manufacturer"),
                S(r, "cast_build_revision") ?? S(r, "build_version"), Kind: "media");
        }
        catch (JsonException) { return null; }
    }

    private static async Task<DiscoveryInfo?> AirPlay(uint ip, HttpClient http, CancellationToken ct)
    {
        byte[] data;
        try
        {
            using var res = await http.GetAsync($"http://{IpUtil.ToText(ip)}:7000/info", ct);
            if (!res.IsSuccessStatusCode) return null;
            data = await res.Content.ReadAsByteArrayAsync(ct);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested) { return null; }
        return ParseAirPlay(data);
    }

    /// <summary>Reads an AirPlay /info answer: name, model, maker, firmware and serial number.</summary>
    public static DiscoveryInfo? ParseAirPlay(byte[] data)
    {
        // Apple TVs and most receivers answer with a binary property list; some with an XML one.
        var dict = BinaryPlist.ReadTopDictionary(data) ?? XmlPlist(Encoding.UTF8.GetString(data));
        if (dict is null) return null;
        dict.TryGetValue("model", out var model);
        dict.TryGetValue("name", out var name);
        dict.TryGetValue("manufacturer", out var maker);
        if (model is null && name is null) return null;
        maker ??= model is not null && (model.StartsWith("AppleTV") || model.StartsWith("AudioAccessory") || model.StartsWith("Mac")) ? "Apple" : null;
        return new DiscoveryInfo("AirPlay", name, model, maker, dict.GetValueOrDefault("sourceVersion") ?? dict.GetValueOrDefault("osBuildVersion"),
            // Some AirPlay receivers (Roku) put a device UUID where the serial number goes: that is not a serial.
            dict.GetValueOrDefault("serialNumber") is { } sn && !Guid.TryParse(sn, out _) ? sn : null, "media");
    }

    private static Dictionary<string, string>? XmlPlist(string text)
    {
        var d = new Dictionary<string, string>();
        foreach (Match m in Regex.Matches(text, @"<key>([^<]+)</key>\s*<string>([^<]*)</string>")) d.TryAdd(m.Groups[1].Value, m.Groups[2].Value);
        return d.Count > 0 ? d : null;
    }

    private static async Task<DiscoveryInfo?> Roku(uint ip, HttpClient http, CancellationToken ct)
    {
        var xml = await Get(http, $"http://{IpUtil.ToText(ip)}:8060/query/device-info", ct);
        if (xml is null) return null;
        try
        {
            var d = XDocument.Parse(xml).Root;
            string? E(string n) => d?.Element(n)?.Value is { Length: > 0 } v ? v : null;
            return new DiscoveryInfo("Roku", E("user-device-name") ?? E("friendly-device-name"), E("model-name") is { } m ? $"{m} ({E("model-number")})" : E("model-number"),
                E("vendor-name") ?? "Roku", E("software-version"), E("serial-number"), "media");
        }
        catch (Exception) { return null; }
    }

    /// <summary>IPP Get-Printer-Attributes (read-only): the printer's make and model, name and firmware.</summary>
    private static async Task<DiscoveryInfo?> Ipp(uint ip, HttpClient http, CancellationToken ct)
    {
        foreach (var path in new[] { "/ipp/print", "/ipp", "/" })
        {
            var uri = $"ipp://{IpUtil.ToText(ip)}:631{path}";
            var body = IppRequest(uri, ["printer-make-and-model", "printer-name", "printer-info", "printer-firmware-string-version", "printer-device-id"]);
            try
            {
                using var content = new ByteArrayContent(body);
                content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/ipp");
                using var res = await http.PostAsync($"http://{IpUtil.ToText(ip)}:631{path}", content, ct);
                if (!res.IsSuccessStatusCode) continue;
                var attrs = ParseIpp(await res.Content.ReadAsByteArrayAsync(ct));
                if (attrs.Count == 0) continue;
                attrs.TryGetValue("printer-make-and-model", out var mm);
                attrs.TryGetValue("printer-device-id", out var devId);
                var maker = devId is null ? null : Regex.Match(devId, @"(?:MFG|MANUFACTURER):([^;]+)").Groups[1].Value is { Length: > 0 } mf ? mf : null;
                attrs.TryGetValue("printer-name", out var name);
                attrs.TryGetValue("printer-firmware-string-version", out var fw);
                return new DiscoveryInfo("IPP", name, mm, maker, fw, Kind: "printer", Detail: attrs.GetValueOrDefault("printer-info"));
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested) { return null; }
        }
        return null;
    }

    public static byte[] IppRequest(string printerUri, string[] wanted)
    {
        var b = new List<byte> { 2, 0, 0, 0x0B, 0, 0, 0, 1, 0x01 };   // IPP 2.0, Get-Printer-Attributes, request 1, operation attributes
        void Attr(byte tag, string name, string value)
        {
            b.Add(tag);
            b.AddRange([(byte)(name.Length >> 8), (byte)name.Length]); b.AddRange(Encoding.ASCII.GetBytes(name));
            var v = Encoding.UTF8.GetBytes(value);
            b.AddRange([(byte)(v.Length >> 8), (byte)v.Length]); b.AddRange(v);
        }
        Attr(0x47, "attributes-charset", "utf-8");
        Attr(0x48, "attributes-natural-language", "en");
        Attr(0x45, "printer-uri", printerUri);
        for (int i = 0; i < wanted.Length; i++) Attr(0x44, i == 0 ? "requested-attributes" : "", wanted[i]);
        b.Add(0x03);
        return b.ToArray();
    }

    public static Dictionary<string, string> ParseIpp(byte[] r)
    {
        var result = new Dictionary<string, string>();
        if (r.Length < 9 || BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(2)) >= 0x0400) return result;   // status: client/server error
        int pos = 8;
        string last = "";
        while (pos < r.Length)
        {
            byte tag = r[pos++];
            if (tag == 0x03) break;
            if (tag < 0x10) continue;                       // a group delimiter
            if (pos + 2 > r.Length) break;
            int nl = BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(pos)); pos += 2;
            if (pos + nl + 2 > r.Length) break;
            var name = Encoding.ASCII.GetString(r, pos, nl); pos += nl;
            int vl = BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(pos)); pos += 2;
            if (pos + vl > r.Length) break;
            if (name.Length > 0) last = name;
            if (tag is >= 0x41 and <= 0x49 && name.Length > 0) result.TryAdd(last, Encoding.UTF8.GetString(r, pos, vl));
            pos += vl;
        }
        return result;
    }

    /// <summary>LLMNR reverse lookup (UDP 5355): Windows answers with its name even when DNS has none.</summary>
    public static async Task<DiscoveryInfo?> LlmnrNameAsync(uint ip, int timeoutMs, CancellationToken ct)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        ushort id = (ushort)Random.Shared.Next(1, 65535);
        var q = new List<byte> { (byte)(id >> 8), (byte)id, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in IpUtil.ReverseName(ip).Split('.')) { q.Add((byte)label.Length); q.AddRange(Encoding.ASCII.GetBytes(label)); }
        q.AddRange([0, 0, 12, 0, 1]);   // PTR, IN
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(Math.Min(timeoutMs, 1000));
        try
        {
            await udp.SendAsync(q.ToArray(), new IPEndPoint(IpUtil.ToIp(ip), 5355), cts.Token);
            var r = await udp.ReceiveAsync(cts.Token);
            var name = DnsMessage.FirstAnswerName(r.Buffer, 12);
            return name is { Length: > 0 } ? new DiscoveryInfo("LLMNR", name.TrimEnd('.'), Kind: "computer") : null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }
}

/// <summary>Reads the string values of the top-level dictionary in an Apple binary property list ("bplist00").</summary>
public static class BinaryPlist
{
    public static Dictionary<string, string>? ReadTopDictionary(byte[] b)
    {
        if (b.Length < 40 || Encoding.ASCII.GetString(b, 0, 6) != "bplist") return null;
        try
        {
            var trailer = b.AsSpan(b.Length - 32);
            int offSize = trailer[6], refSize = trailer[7];
            long count = BinaryPrimitives.ReadInt64BigEndian(trailer[8..]), top = BinaryPrimitives.ReadInt64BigEndian(trailer[16..]),
                 table = BinaryPrimitives.ReadInt64BigEndian(trailer[24..]);
            long Uint(int at, int size) { long v = 0; for (int i = 0; i < size; i++) v = v << 8 | b[at + i]; return v; }
            int Offset(long obj) => (int)Uint((int)(table + obj * offSize), offSize);
            (long Len, int Start) Length(int at)
            {
                int low = b[at] & 0x0F;
                if (low != 0x0F) return (low, at + 1);
                int size = 1 << (b[at + 1] & 0x0F);   // an int object follows with the real length
                return (Uint(at + 2, size), at + 2 + size);
            }
            string? Str(long obj)
            {
                int at = Offset(obj);
                int kind = b[at] >> 4;
                var (len, start) = Length(at);
                return kind switch
                {
                    0x5 => Encoding.ASCII.GetString(b, start, (int)len),
                    0x6 => Encoding.BigEndianUnicode.GetString(b, start, (int)len * 2),
                    0x1 => Uint(at + 1, 1 << (b[at] & 0x0F)).ToString(),
                    _ => null,
                };
            }
            int d = Offset(top);
            if (b[d] >> 4 != 0xD || count <= 0) return null;
            var (n, s) = Length(d);
            var result = new Dictionary<string, string>();
            for (int i = 0; i < n; i++)
            {
                var key = Str(Uint(s + i * refSize, refSize));
                var val = Str(Uint(s + (int)(n + i) * refSize, refSize));
                if (key != null && val != null) result.TryAdd(key, val);
            }
            return result;
        }
        catch (Exception e) when (e is IndexOutOfRangeException or ArgumentException) { return null; }
    }
}
