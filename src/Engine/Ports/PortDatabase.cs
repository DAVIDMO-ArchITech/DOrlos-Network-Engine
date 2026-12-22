using Microsoft.Data.Sqlite;

namespace DOrlos.Network;

public enum PortProto : byte { Tcp = 1, Udp = 2, Sctp = 3, Dccp = 4 }

/// <summary>What a port is used for. Matches the categories in the research brief.</summary>
public enum PortCategory : byte
{
    Other = 0, Web, RemoteAccess, FileSharing, Mail, DirectoryAuth, Database, NetworkMgmt, NetworkService, Discovery, Vpn,
    Voip, Camera, Printer, Media, SmartHome, Gaming, Industrial, Building, Medical, ServerMgmt, Virtualization, Storage,
    Messaging, DevTools, RemoteMgmtTool, Malware,
}

/// <summary>Where a service entry came from.</summary>
public enum PortSource : byte
{
    /// <summary>The IANA Service Name and Port Number Registry: the official assignment.</summary>
    Iana = 0,
    /// <summary>Our own list of real-world uses (ports-known.jsonl), which also chooses the best-known service.</summary>
    Known = 1,
}

/// <summary>One service that uses a port. A port can have several; <see cref="Rank"/> 1 is the best-known.</summary>
public sealed record PortService(
    int Port, int PortEnd, PortProto Proto, int Rank, string Name, string Short, string Description,
    PortCategory Category, PortSource Source, bool Official, IReadOnlyList<DeviceType> Devices, string Risk)
{
    public bool IsRange => PortEnd > Port;
}

/// <summary>Everything known about one port number on one protocol, best-known service first.</summary>
public sealed record PortInfo(int Port, PortProto Proto, IReadOnlyList<PortService> Services, string RangeName)
{
    /// <summary>The best-known service, or null when nothing is assigned or known.</summary>
    public PortService? Best => Services.Count > 0 ? Services[0] : null;
    public IEnumerable<PortService> Alternatives => Services.Skip(1);
}

/// <summary>
/// The port database: every port 0–65535 on TCP and UDP (plus SCTP and DCCP where IANA lists them), with the best-known
/// service and every alternative on the same number. Read from the shared reference database (see <see cref="ReferenceDb"/>)
/// into memory on first use.
/// </summary>
public sealed class PortDatabase
{
    private static readonly Lock _gate = new();
    private static PortDatabase? _shared;

    /// <summary>The database built into the engine, loaded on first use.</summary>
    public static PortDatabase Shared
    {
        get
        {
            lock (_gate)
            {
                if (_shared is null) { using var db = ReferenceDb.Open(); _shared = Load(db); }
                return _shared;
            }
        }
    }

    public int ServiceCount => _all.Length;

    private readonly PortService[] _all;
    private readonly Dictionary<(int Port, PortProto Proto), PortService[]> _byPort;
    private readonly PortService[] _ranges;
    private readonly Dictionary<string, string> _serviceNames;

    private PortDatabase(PortService[] all, Dictionary<string, string> serviceNames)
    {
        _all = all; _serviceNames = serviceNames;
        _byPort = all.Where(s => !s.IsRange).GroupBy(s => (s.Port, s.Proto))
                     .ToDictionary(g => g.Key, g => g.OrderBy(s => s.Rank).ToArray());
        _ranges = all.Where(s => s.IsRange).OrderBy(s => s.Rank).ToArray();
    }

    /// <summary>Reads the port tables from an open reference database.</summary>
    public static PortDatabase Load(SqliteConnection db)
    {
        var devices = new Dictionary<long, List<DeviceType>>();
        using (var c = db.CreateCommand())
        {
            c.CommandText = "SELECT service_id, device_type FROM port_service_device";
            using var r = c.ExecuteReader();
            while (r.Read())
                if (Enum.TryParse<DeviceType>(r.GetString(1), out var t))
                {
                    if (!devices.TryGetValue(r.GetInt64(0), out var l)) devices[r.GetInt64(0)] = l = [];
                    l.Add(t);
                }
        }

        var all = new List<PortService>(16000);
        using (var c = db.CreateCommand())
        {
            c.CommandText = "SELECT id, port, port_end, proto, rank, service, short, description, category, origin, official, risk FROM port_service";
            using var r = c.ExecuteReader();
            while (r.Read())
                all.Add(new PortService(r.GetInt32(1), r.GetInt32(2), ProtoOf(r.GetString(3)), r.GetInt32(4), r.GetString(5), r.GetString(6),
                    r.GetString(7), CategoryOf(r.GetString(8)), r.GetString(9) == "known" ? PortSource.Known : PortSource.Iana,
                    r.GetInt32(10) != 0, devices.TryGetValue(r.GetInt64(0), out var d) ? d : [], r.GetString(11)));
        }

        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using (var c = db.CreateCommand())
        {
            c.CommandText = "SELECT name, description FROM service_name";
            using var r = c.ExecuteReader();
            while (r.Read()) names[r.GetString(0)] = r.GetString(1);
        }
        return new PortDatabase(all.ToArray(), names);
    }

    public static PortProto ProtoOf(string s) => s switch
    {
        "tcp" => PortProto.Tcp, "udp" => PortProto.Udp, "sctp" => PortProto.Sctp, "dccp" => PortProto.Dccp,
        _ => throw new InvalidDataException($"Unknown protocol \"{s}\"."),
    };

    /// <summary>"remote-access" → <see cref="PortCategory.RemoteAccess"/>.</summary>
    public static PortCategory CategoryOf(string s) =>
        Enum.TryParse<PortCategory>(s.Replace("-", ""), ignoreCase: true, out var c) ? c : PortCategory.Other;

    // ── Lookup ────────────────────────────────────────────────────────────────

    /// <summary>Everything known about a port. Never null: an unassigned port still gets its IANA range name.</summary>
    public PortInfo Lookup(int port, PortProto proto = PortProto.Tcp)
    {
        if ((uint)port > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        var list = new List<PortService>();
        if (_byPort.TryGetValue((port, proto), out var exact)) list.AddRange(exact);
        foreach (var r in _ranges)
            if (r.Proto == proto && port >= r.Port && port <= r.PortEnd) list.Add(r);
        return new PortInfo(port, proto, list, RangeName(port));
    }

    /// <summary>A short label for a table column ("RDP", "HTTP-alt"), or null when nothing uses the port.</summary>
    public string? Short(int port, PortProto proto = PortProto.Tcp) => Lookup(port, proto).Best?.Short;

    /// <summary>"3389 (RDP)", or just "3389" when nothing uses the port.</summary>
    public string Describe(int port, PortProto proto = PortProto.Tcp) =>
        Short(port, proto) is { } s ? $"{port} ({s})" : port.ToString();

    /// <summary>"445 – Windows file sharing (SMB)": the port with the best-known service in plain words.</summary>
    public string Explain(int port, PortProto proto = PortProto.Tcp) =>
        Lookup(port, proto).Best is { } b ? $"{port} – {b.Name}" : port.ToString();

    /// <summary>
    /// What an IANA service name means, for decoding mDNS / DNS-SD types such as <c>_ipp._tcp</c> or <c>ipp</c>.
    /// </summary>
    public string? ServiceName(string name)
    {
        var key = name.Trim().TrimStart('_');
        int dot = key.IndexOf('.');
        if (dot > 0) key = key[..dot];
        return _serviceNames.GetValueOrDefault(key);
    }

    /// <summary>Every service on record, for browsing and export.</summary>
    public IReadOnlyList<PortService> All => _all;

    /// <summary>The IANA range a port falls in.</summary>
    public static string RangeName(int port) => port switch
    {
        <= 1023 => "System port (0–1023)",
        <= 49151 => "Registered port (1024–49151)",
        _ => "Dynamic / private port (49152–65535)",
    };
}
