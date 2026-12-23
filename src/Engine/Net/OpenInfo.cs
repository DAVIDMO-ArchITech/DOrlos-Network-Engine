using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace DOrlos.Network;

/// <summary>
/// "What is it" answers devices give without a login: Philips Hue, Shelly, QNAP, HPE iLO, Redfish, UniFi Network,
/// VMware and NUT UPS servers. Each is one small read-only request to one device; nothing logs in or changes anything.
/// (Cast, AirPlay, Roku, IPP, MikroTik, Ubiquiti and WS-Discovery are in <see cref="DeviceProbes"/> and
/// <see cref="DiscoveryListener"/>.) Built from public documentation; most aren't checked on a real device yet.
/// </summary>
public static class OpenInfo
{
    /// <summary>Ports that make one of these worth asking, beyond the usual web ports.</summary>
    public static readonly int[] Ports = [3493, 8443];

    /// <summary>
    /// An HttpClient for device probes: device web pages use self-made certificates, so those are accepted. Nothing is
    /// sent but the request itself; only the device's own answer is read.
    /// </summary>
    public static HttpClient NewHttp(int timeoutMs) => new(new SocketsHttpHandler
    {
        ConnectTimeout = TimeSpan.FromMilliseconds(Math.Max(1000, timeoutMs)), UseProxy = false, UseCookies = false, AllowAutoRedirect = false,
        AutomaticDecompression = System.Net.DecompressionMethods.All,
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
    }) { Timeout = TimeSpan.FromMilliseconds(Math.Max(1500, timeoutMs)) };

    /// <summary>Asks each source that fits the open ports. Returns what was learned (often nothing).</summary>
    public static async Task<List<DiscoveryInfo>> AskAsync(uint ip, IReadOnlyCollection<int> open, HttpClient http, CancellationToken ct)
    {
        string a = IpUtil.ToText(ip);
        var jobs = new List<Task<DiscoveryInfo?>>();
        void Get(int port, bool https, string path, Func<string, DiscoveryInfo?> parse)
        {
            if (open.Contains(port)) jobs.Add(Safe(async () => await Text(http, $"{(https ? "https" : "http")}://{a}:{port}{path}", ct) is { } body ? parse(body) : null));
        }
        Get(80, false, "/api/config", ParseHue);
        Get(80, false, "/shelly", ParseShelly);
        if (open.Contains(8080)) Get(8080, false, "/cgi-bin/authLogin.cgi", ParseQnap);
        else if (open.Contains(443)) Get(443, true, "/cgi-bin/authLogin.cgi", ParseQnap);
        Get(443, true, "/xmldata?item=all", ParseIlo);
        Get(443, true, "/redfish/v1/", ParseRedfish);
        Get(8443, true, "/status", ParseUnifiStatus);
        if (open.Contains(443)) jobs.Add(Safe(() => VmwareAsync(http, a, ct)));
        if (open.Contains(3493)) jobs.Add(Safe(() => NutAsync(a, ct)));
        var found = await Task.WhenAll(jobs);
        return found.OfType<DiscoveryInfo>().ToList();
    }

    private static async Task<DiscoveryInfo?> Safe(Func<Task<DiscoveryInfo?>> job)
    {
        try { return await job(); }
        catch (Exception ex) when (ex is HttpRequestException or IOException or SocketException or JsonException or System.Xml.XmlException
                                   or InvalidOperationException or FormatException or ArgumentException or TaskCanceledException or OperationCanceledException) { return null; }
    }

    private static async Task<string?> Text(HttpClient http, string url, CancellationToken ct)
    {
        using var res = await http.GetAsync(url, ct);
        if (!res.IsSuccessStatusCode) return null;
        var body = await res.Content.ReadAsStringAsync(ct);
        return body.Length > 256 * 1024 ? null : body;
    }

    private static string? Join(params string?[] parts) =>
        parts.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p!.Trim()).ToList() is { Count: > 0 } l ? string.Join(" · ", l) : null;

    private static string? J(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v.ValueKind switch
        {
            JsonValueKind.String => v.GetString() is { Length: > 0 } s ? s : null,
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => v.ToString(),
            _ => null,
        } : null;

    private static string? X(XDocument d, string name) =>
        d.Descendants().FirstOrDefault(e => e.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value.Trim() is { Length: > 0 } v ? v : null;

    /// <summary>Philips Hue: GET /api/config answers name, model and software version without a login.</summary>
    public static DiscoveryInfo? ParseHue(string body)
    {
        using var doc = JsonDocument.Parse(body);
        var r = doc.RootElement;
        if (J(r, "bridgeid") is null || J(r, "modelid") is not { } model) return null;
        return new DiscoveryInfo("Hue", J(r, "name"), $"Hue bridge {model}", "Signify (Philips Hue)", J(r, "swversion"), Kind: "smart-home",
            Detail: J(r, "apiversion") is { } v ? $"API {v}" : null);
    }

    /// <summary>Shelly: GET /shelly (generation 1 gives "type", later ones "model" and "gen").</summary>
    public static DiscoveryInfo? ParseShelly(string body)
    {
        using var doc = JsonDocument.Parse(body);
        var r = doc.RootElement;
        string? model = J(r, "model") ?? J(r, "type");
        if (model is null || J(r, "mac") is null) return null;
        return new DiscoveryInfo("Shelly", J(r, "name"), J(r, "app") is { } app ? $"Shelly {app} ({model})" : $"Shelly {model}", "Shelly",
            J(r, "ver") ?? J(r, "fw"), Kind: "smart-home",
            Detail: Join(J(r, "gen") is { } g ? $"generation {g}" : "generation 1", (J(r, "auth_en") ?? J(r, "auth")) is "false" or "False" ? "no login set" : null));
    }

    /// <summary>QNAP: /cgi-bin/authLogin.cgi without a login answers model, firmware and name (the login page uses them).</summary>
    public static DiscoveryInfo? ParseQnap(string body)
    {
        var d = XDocument.Parse(body);
        if (d.Root?.Name.LocalName != "QDocRoot") return null;
        string? model = X(d, "displayModelName") ?? X(d, "modelName") ?? X(d, "internalModelName");
        if (model is null) return null;
        return new DiscoveryInfo("QNAP", X(d, "hostname"), model, "QNAP", X(d, "version") is { } v ? v + (X(d, "build") is { } b ? $" build {b}" : "") : null, Kind: "nas");
    }

    /// <summary>HPE iLO: /xmldata?item=all (meant for HPE's own discovery tools) gives server model, serial and iLO firmware.</summary>
    public static DiscoveryInfo? ParseIlo(string body)
    {
        var d = XDocument.Parse(body);
        if (d.Root?.Name.LocalName != "RIMP") return null;
        string? server = X(d, "SPN"), ilo = X(d, "PN");
        if (server is null && ilo is null) return null;
        return new DiscoveryInfo("HPE iLO", null, server ?? "ProLiant server", "HPE", X(d, "FWRI"), X(d, "SBSN"), "server-management", ilo);
    }

    /// <summary>Redfish service root: open by the standard, so tools can find the login; newer boards name themselves.</summary>
    public static DiscoveryInfo? ParseRedfish(string body)
    {
        using var doc = JsonDocument.Parse(body);
        var r = doc.RootElement;
        if (J(r, "RedfishVersion") is not { } ver) return null;
        string? vendor = J(r, "Vendor"), product = J(r, "Product");
        if (vendor is null && r.TryGetProperty("Oem", out var oem) && oem.ValueKind == JsonValueKind.Object)
            vendor = oem.EnumerateObject().Select(p => p.Name).FirstOrDefault() switch
            {
                "Dell" => "Dell", "Hpe" or "Hp" => "HPE", "Lenovo" => "Lenovo", "Supermicro" => "Supermicro", { } other => other, null => null,
            };
        return new DiscoveryInfo("Redfish", null, product ?? "Server management board", vendor, Kind: "server-management", Detail: $"Redfish {ver}");
    }

    /// <summary>UniFi Network application: /status says it is up and which version, without a login.</summary>
    public static DiscoveryInfo? ParseUnifiStatus(string body)
    {
        using var doc = JsonDocument.Parse(body);
        if (!doc.RootElement.TryGetProperty("meta", out var meta) || J(meta, "server_version") is not { } ver) return null;
        return new DiscoveryInfo("UniFi", null, "UniFi Network application", "Ubiquiti", ver, Kind: "server");
    }

    private static async Task<DiscoveryInfo?> VmwareAsync(HttpClient http, string ip, CancellationToken ct)
    {
        const string body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\">" +
                            "<soapenv:Body><RetrieveServiceContent xmlns=\"urn:vim25\"><_this type=\"ServiceInstance\">ServiceInstance</_this>" +
                            "</RetrieveServiceContent></soapenv:Body></soapenv:Envelope>";
        using var req = new HttpRequestMessage(HttpMethod.Post, $"https://{ip}/sdk") { Content = new StringContent(body, Encoding.UTF8, "text/xml") };
        req.Headers.TryAddWithoutValidation("SOAPAction", "urn:vim25/6.0");
        using var res = await http.SendAsync(req, ct);
        return res.IsSuccessStatusCode ? ParseVmware(await res.Content.ReadAsStringAsync(ct)) : null;
    }

    /// <summary>The "about" block VMware hosts give before login (it is how clients learn which API to speak).</summary>
    public static DiscoveryInfo? ParseVmware(string body)
    {
        var d = XDocument.Parse(body);
        if (X(d, "fullName") is not { } full) return null;
        return new DiscoveryInfo("VMware", null, X(d, "name") ?? full, X(d, "vendor") ?? "VMware", X(d, "version"), Kind: "hypervisor", Detail: full);
    }

    private static async Task<DiscoveryInfo?> NutAsync(string ip, CancellationToken ct)
    {
        using var tcp = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(4000);
        await tcp.ConnectAsync(ip, 3493, cts.Token);
        var s = tcp.GetStream();
        async Task<string> Ask(string cmd, string end)
        {
            await s.WriteAsync(Encoding.ASCII.GetBytes(cmd + "\n"), cts.Token);
            var sb = new StringBuilder();
            var buf = new byte[4096];
            while (!sb.ToString().Contains(end, StringComparison.Ordinal) && !sb.ToString().StartsWith("ERR", StringComparison.Ordinal) && sb.Length < 64 * 1024)
            {
                int n = await s.ReadAsync(buf, cts.Token);
                if (n == 0) break;
                sb.Append(Encoding.ASCII.GetString(buf, 0, n));
            }
            return sb.ToString();
        }
        var list = await Ask("LIST UPS", "END LIST UPS");
        var name = Regex.Match(list, @"^UPS (\S+)", RegexOptions.Multiline);
        if (!name.Success) return null;
        var vars = await Ask($"LIST VAR {name.Groups[1].Value}", "END LIST VAR");
        await s.WriteAsync("LOGOUT\n"u8.ToArray(), cts.Token);
        return ParseNut(name.Groups[1].Value, vars);
    }

    /// <summary>A NUT server's variable list for one UPS: maker, model, serial, status and charge.</summary>
    public static DiscoveryInfo? ParseNut(string ups, string vars)
    {
        var v = new Dictionary<string, string>();
        foreach (Match m in Regex.Matches(vars, @"^VAR \S+ (\S+) ""(.*)""", RegexOptions.Multiline)) v.TryAdd(m.Groups[1].Value, m.Groups[2].Value);
        if (v.Count == 0) return null;
        string? status = v.GetValueOrDefault("ups.status") switch
        {
            null => null, var st when st.Contains("OB") => "on battery", var st when st.Contains("OL") => "on mains power", var st => st,
        };
        return new DiscoveryInfo("NUT", ups, v.GetValueOrDefault("ups.model") ?? v.GetValueOrDefault("device.model") ?? "UPS",
            v.GetValueOrDefault("ups.mfr") ?? v.GetValueOrDefault("device.mfr"), v.GetValueOrDefault("ups.firmware"),
            v.GetValueOrDefault("ups.serial") ?? v.GetValueOrDefault("device.serial"), "ups",
            Join(status, v.GetValueOrDefault("battery.charge") is { } c ? $"battery {c}%" : null,
                 v.GetValueOrDefault("battery.runtime") is { } rt && double.TryParse(rt, CultureInfo.InvariantCulture, out var sec) ? $"{sec / 60:0} min left" : null));
    }
}
