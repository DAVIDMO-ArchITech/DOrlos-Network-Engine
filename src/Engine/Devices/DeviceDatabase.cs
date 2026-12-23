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
            cmd.CommandText = "SELECT family_id, kind, pattern FROM device_signal WHERE kind IN ('snmp_objectid','snmp_enterprise')";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                if (!fams.TryGetValue(r.GetString(0), out var f)) continue;
                var pattern = r.GetString(2).Trim();
                if (r.GetString(1) == "snmp_objectid") d._prefixes.TryAdd(pattern, f);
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
        // A maker's enterprise number, from any model or prefix under it, so an unknown model still names its maker.
        foreach (var (oid, m) in d._models) AddBrand(d, oid, m.Fam);
        foreach (var (oid, f) in d._prefixes) AddBrand(d, oid, f);
        foreach (var (ent, list) in d._enterprises) d._enterpriseBrand.TryAdd(ent, (list[0].Brand, Common(list)));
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
        return _enterpriseBrand.TryGetValue(ent, out var b) ? new(SnmpMatch.Maker, b.Brand, b.Type, null, null, null, null, null, null) : null;
    }

    /// <summary>Enterprise numbers used by agents that run on many makers' devices, so they don't name a maker.</summary>
    private static readonly HashSet<int> Generic = [8072 /* net-snmp */, 2021 /* UCD */, 311 /* Microsoft */, 99999, 4413 /* Broadcom FASTPATH */];
}
