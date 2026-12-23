using Microsoft.Data.Sqlite;

namespace DOrlos.Network;

/// <summary>How closely an SNMP sysObjectID matched the device database.</summary>
public enum SnmpMatch : byte
{
    /// <summary>The exact sysObjectID of one model (from the maker's MIB files).</summary>
    Model = 3,
    /// <summary>Under a device family's sysObjectID prefix; the family is known, the exact model is not.</summary>
    Family = 2,
    /// <summary>Only the maker's IANA enterprise number matched.</summary>
    Maker = 1,
}

/// <summary>What the device database says about one sysObjectID.</summary>
public sealed record DeviceIdentity(
    SnmpMatch Match, string Brand, DeviceType Type, string? FamilyId, string? Family, string? Model, string? ModelDescription,
    string? Status, string? Manage)
{
    /// <summary>"Cisco Catalyst 2960 · catalyst296024", "Cisco Catalyst 9300", or just "Cisco": the most exact name known.
    /// Model names come from MIB files and are often terse, so the family leads.</summary>
    public string DisplayName
    {
        get
        {
            var name = Family is { Length: > 0 } f ? (f.StartsWith(Brand, StringComparison.OrdinalIgnoreCase) ? f : $"{Brand} {f}") : Brand;
            return Model is { Length: > 0 } m && !name.Contains(m, StringComparison.OrdinalIgnoreCase) ? $"{name} · {m}" : name;
        }
    }
}

/// <summary>
/// The device catalog from the shared reference database: brands, device families and exact models, looked up by
/// the SNMP sysObjectID a device reports. Loaded once (about 15,000 models), then every lookup is in memory.
/// </summary>
public sealed class DeviceDatabase
{
    private sealed record Fam(string Id, string Brand, DeviceType Type, string Family, string Manage);

    private readonly Dictionary<string, (Fam Fam, string Model, string? Description, string? Status)> _models = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Fam> _prefixes = new(StringComparer.Ordinal);
    private readonly Dictionary<int, List<Fam>> _enterprises = [];
    private readonly Dictionary<int, (string Brand, DeviceType Type)> _enterpriseBrand = [];
    private readonly Dictionary<int, string> _ianaOrg = [];
    private readonly List<(System.Text.RegularExpressions.Regex Rx, Fam Fam)> _descr = [];

    private readonly Dictionary<string, int[]> _familyPorts = new(StringComparer.Ordinal);
    private readonly Dictionary<DeviceType, int[]> _typePorts = [];

    private static readonly Lock _gate = new();
    private static DeviceDatabase? _shared;

    /// <summary>The built-in database, loaded on first use.</summary>
    public static DeviceDatabase Shared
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

    public int ModelCount => _models.Count;
    public int FamilyPrefixCount => _prefixes.Count;
    private int _brands = -1;
    /// <summary>Makers with device families or exact models in the catalog (their MIB files, read into the database).</summary>
    public int BrandCount => _brands >= 0 ? _brands
        : _brands = _models.Values.Select(v => v.Fam.Brand).Concat(_prefixes.Values.Select(f => f.Brand)).Distinct(StringComparer.OrdinalIgnoreCase).Count();
    /// <summary>Device families with their own sysObjectID branch.</summary>
    public int FamilyCount => _models.Values.Select(v => v.Fam.Id).Concat(_prefixes.Values.Select(f => f.Id)).Distinct(StringComparer.Ordinal).Count();

    public static DeviceDatabase Load(SqliteConnection db)
    {
        var d = new DeviceDatabase();
        var fams = new Dictionary<string, Fam>(StringComparer.Ordinal);
        using (var cmd = db.CreateCommand())
        {
            cmd.CommandText = "SELECT f.id, b.name, f.type, f.family, f.manage FROM device_family f JOIN brand b ON b.id = f.brand_id";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var type = Enum.TryParse<DeviceType>(r.GetString(2), out var t) ? t : DeviceType.Unknown;
                fams[r.GetString(0)] = new Fam(r.GetString(0), r.GetString(1), type, r.GetString(3), r.GetString(4));
            }
        }
        using (var cmd = db.CreateCommand())
        {
            cmd.CommandText = "SELECT family_id, kind, pattern FROM device_signal WHERE kind IN ('snmp_objectid','snmp_enterprise','snmp_sysdescr')";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                if (!fams.TryGetValue(r.GetString(0), out var f)) continue;
                var pattern = r.GetString(2).Trim();
                if (r.GetString(1) == "snmp_sysdescr")
                {
                    try { d._descr.Add((new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50)), f)); }
                    catch (ArgumentException) { }
                }
                else if (r.GetString(1) == "snmp_objectid") d._prefixes.TryAdd(pattern, f);
                else if (int.TryParse(pattern, out int ent))
                {
                    if (!d._enterprises.TryGetValue(ent, out var list)) d._enterprises[ent] = list = [];
                    list.Add(f);
                }
            }
        }
        using (var cmd = db.CreateCommand())
        {
            cmd.CommandText = "SELECT family_id, sys_object_id, model, description, status FROM device_model";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                if (!fams.TryGetValue(r.GetString(0), out var f)) continue;
                d._models.TryAdd(r.GetString(1), (f, r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4)));
            }
        }
        // Likely TCP ports: per family in the research's order, and per device type by how many families have them.
        using (var cmd = db.CreateCommand())
        {
            cmd.CommandText = "SELECT family_id, port FROM device_port WHERE proto = 'tcp' ORDER BY family_id, ord";
            using var r = cmd.ExecuteReader();
            var byFam = new Dictionary<string, List<int>>(StringComparer.Ordinal);
            while (r.Read())
            {
                if (!byFam.TryGetValue(r.GetString(0), out var l)) byFam[r.GetString(0)] = l = [];
                l.Add(r.GetInt32(1));
            }
            foreach (var (id, l) in byFam) d._familyPorts[id] = l.ToArray();
            foreach (var g in byFam.Where(kv => fams.ContainsKey(kv.Key)).GroupBy(kv => fams[kv.Key].Type))
                d._typePorts[g.Key] = g.SelectMany(kv => kv.Value.Distinct()).GroupBy(p => p)
                    .Where(pg => pg.Count() >= Math.Max(2, g.Count() / 20)).OrderByDescending(pg => pg.Count()).ThenBy(pg => pg.Key)
                    .Select(pg => pg.Key).Take(40).ToArray();
        }

        // A maker's enterprise number, from any model or prefix under it, so an unknown model still names its maker.
        foreach (var (oid, m) in d._models) AddBrand(d, oid, m.Fam);
        foreach (var (oid, f) in d._prefixes) AddBrand(d, oid, f);
        foreach (var (ent, list) in d._enterprises) d._enterpriseBrand.TryAdd(ent, (list[0].Brand, Common(list)));

        // Brands with their enterprise numbers (brands.jsonl): a maker with no researched family still names itself.
        try
        {
            using var cmd = db.CreateCommand();
            cmd.CommandText = "SELECT e.enterprise, b.name, b.usual_type, e.label FROM brand_enterprise e JOIN brand b ON b.id = e.brand_id ORDER BY e.enterprise, b.id";
            using var r = cmd.ExecuteReader();
            var seen = new Dictionary<int, int>();
            while (r.Read())
            {
                int ent = r.GetInt32(0);
                var type = !r.IsDBNull(2) && Enum.TryParse<DeviceType>(r.GetString(2), out var t) ? t : DeviceType.Unknown;
                seen[ent] = seen.GetValueOrDefault(ent) + 1;
                if (seen[ent] == 1) d._enterpriseBrand.TryAdd(ent, (r.GetString(1), type));
                else if (d._enterpriseBrand.TryGetValue(ent, out var cur) && cur.Type != type) d._enterpriseBrand[ent] = (cur.Brand, DeviceType.Unknown);
            }
        }
        catch (SqliteException) { }

        // Every other maker, from the IANA registry (missing in databases built before it was added).
        try
        {
            using var cmd = db.CreateCommand();
            cmd.CommandText = "SELECT number, org FROM snmp_enterprise";
            using var r = cmd.ExecuteReader();
            while (r.Read()) d._ianaOrg[r.GetInt32(0)] = r.GetString(1);
        }
        catch (SqliteException) { }
        return d;
    }

    private static void AddBrand(DeviceDatabase d, string oid, Fam f)
    {
        if (Enterprise(oid) is int ent && !d._enterprises.ContainsKey(ent)) d._enterpriseBrand.TryAdd(ent, (f.Brand, DeviceType.Unknown));
    }

    private static DeviceType Common(List<Fam> list) =>
        list.Select(f => f.Type).Distinct().Count() == 1 ? list[0].Type : DeviceType.Unknown;

    private const string EnterprisesRoot = "1.3.6.1.4.1.";

    /// <summary>The IANA enterprise number in a sysObjectID (1.3.6.1.4.1.<b>9</b>.1.2435 → 9), or null.</summary>
    public static int? Enterprise(string? oid)
    {
        if (oid is null || !oid.StartsWith(EnterprisesRoot, StringComparison.Ordinal)) return null;
        var rest = oid.AsSpan(EnterprisesRoot.Length);
        int dot = rest.IndexOf('.');
        return int.TryParse(dot < 0 ? rest : rest[..dot], out int e) ? e : null;
    }

    /// <summary>
    /// Looks up a sysObjectID: the exact model first, then the longest family prefix, then the maker's enterprise
    /// number. Returns null for unknown makers and for IDs shared by many makers' agents (net-snmp, Windows).
    /// </summary>
    /// <summary>
    /// Identifies by sysObjectID first; when that names only the maker (or nothing), the sysDescr text can still name the
    /// family: printers often share one ID across every model, and badge brands (Savin, Lanier, Copystar) show only there.
    /// </summary>
    public DeviceIdentity? Identify(string? sysObjectId, string? sysDescr)
    {
        var id = Identify(sysObjectId);
        if (id is { Match: > SnmpMatch.Maker } || string.IsNullOrWhiteSpace(sysDescr)) return id;
        foreach (var (rx, f) in _descr)
        {
            bool hit;
            try { hit = rx.IsMatch(sysDescr); } catch (System.Text.RegularExpressions.RegexMatchTimeoutException) { hit = false; }
            if (hit && (id == null || id.Brand.Equals(f.Brand, StringComparison.OrdinalIgnoreCase) || id.Type == DeviceType.Unknown))
                return new(SnmpMatch.Family, f.Brand, f.Type, f.Id, f.Family, null, null, null, f.Manage);
        }
        return id;
    }

    public DeviceIdentity? Identify(string? sysObjectId)
    {
        var oid = sysObjectId?.Trim().TrimStart('.');
        if (string.IsNullOrEmpty(oid)) return null;
        if (oid.StartsWith("iso.", StringComparison.Ordinal)) oid = "1." + oid[4..];

        if (_models.TryGetValue(oid, out var m))
            return new(SnmpMatch.Model, m.Fam.Brand, m.Fam.Type, m.Fam.Id, m.Fam.Family, m.Model, m.Description, m.Status, m.Fam.Manage);

        for (var p = oid; p.Length > EnterprisesRoot.Length; )
        {
            if (_prefixes.TryGetValue(p, out var f))
                return new(SnmpMatch.Family, f.Brand, f.Type, f.Id, f.Family, null, null, null, f.Manage);
            int dot = p.LastIndexOf('.');
            if (dot <= 0) break;
            p = p[..dot];
        }

        if (Enterprise(oid) is not int ent || Generic.Contains(ent)) return null;
        if (_enterprises.TryGetValue(ent, out var fams) && fams.Count == 1)
        {
            var f = fams[0];
            return new(SnmpMatch.Family, f.Brand, f.Type, f.Id, f.Family, null, null, null, f.Manage);
        }
        if (_enterpriseBrand.TryGetValue(ent, out var b)) return new(SnmpMatch.Maker, b.Brand, b.Type, null, null, null, null, null, null);
        return _ianaOrg.TryGetValue(ent, out var org) ? new(SnmpMatch.Maker, ShortOrg(org), DeviceType.Unknown, null, null, null, null, null, null) : null;
    }

    /// <summary>The organization that owns an SNMP enterprise number, from the IANA registry.</summary>
    public string? EnterpriseOwner(int enterprise) => _ianaOrg.GetValueOrDefault(enterprise);

    private static readonly string[] OrgSuffixes =
        [", Inc.", ", Inc", " Inc.", " Inc", ", Ltd.", " Ltd.", " Ltd", ", LLC", " LLC", " Co.", " Corporation", " Corp.", " Corp", " GmbH", " AG", " S.A.", " B.V.", " Limited", " Industries", " Co"];

    /// <summary>"Brother Industries, Ltd." → "Brother".</summary>
    internal static string ShortOrg(string org)
    {
        var s = org.Trim();
        for (bool cut = true; cut; )
        {
            cut = false;
            foreach (var x in OrgSuffixes)
                if (s.Length > x.Length + 2 && s.EndsWith(x, StringComparison.OrdinalIgnoreCase)) { s = s[..^x.Length].TrimEnd(' ', ','); cut = true; }
        }
        return s;
    }

    /// <summary>
    /// TCP ports a device like this usually has open, most telling first: the family's own list when the family is
    /// known, otherwise the ports common across that device type's families. Empty when nothing is known.
    /// </summary>
    public IReadOnlyList<int> LikelyPorts(string? familyId, DeviceType type)
    {
        if (familyId != null && _familyPorts.TryGetValue(familyId, out var f)) return f;
        return _typePorts.TryGetValue(type, out var t) ? t : [];
    }

    /// <summary>Enterprise numbers used by agents that run on many makers' devices, so they don't name a maker.</summary>
    private static readonly HashSet<int> Generic = [8072 /* net-snmp */, 2021 /* UCD */, 311 /* Microsoft */, 99999, 4413 /* Broadcom FASTPATH */];
}
