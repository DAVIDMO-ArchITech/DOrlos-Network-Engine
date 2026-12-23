using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;

namespace DOrlos.Network;

public enum OuiBlock : byte { MaL = 0, MaM = 1, MaS = 2, Iab = 3, Cid = 4, Other = 5 }

/// <summary>One registered MAC block.</summary>
public sealed record OuiInfo(string Vendor, string ShortName, string Country, OuiBlock Block, int PrefixBits,
                             DeviceType Type, bool StrongType, bool IsPrivateListing)
{
    public string BlockName => Block switch
    {
        OuiBlock.MaL => "MA-L (/24)",
        OuiBlock.MaM => "MA-M (/28)",
        OuiBlock.MaS => "MA-S (/36)",
        OuiBlock.Iab => "IAB (/36)",
        OuiBlock.Cid => "CID",
        _ => $"/{PrefixBits}",
    };
}

/// <summary>
/// Offline MAC vendor database. Three hash tables keyed by the 24-, 28- and 36-bit prefix;
/// a lookup is at most three dictionary probes (longest prefix wins), so it takes well under a microsecond.
/// The file is a Brotli-compressed binary written by <see cref="OuiBuilder"/>.
/// </summary>
public sealed class OuiDatabase
{
    /// <summary>File signature (kept from Multi-Net Scanner, which created the format, so existing files still load).</summary>
    internal const string Magic = "DMNSOUI1";

    private readonly string[] _strings;
    private readonly Entry[] _entries;
    private readonly Dictionary<ulong, int> _t24, _t28, _t36;

    internal readonly record struct Entry(int Long, int Short, int Country, DeviceType Type, byte Flags, int Bits);

    public DateTime BuiltUtc { get; }
    public string Sources { get; }
    public int Count => _entries.Length;
    private int _makers = -1;
    /// <summary>Different makers the address blocks belong to.</summary>
    public int MakerCount => _makers >= 0 ? _makers : _makers = _entries.Select(e => e.Long).Distinct().Count();
    public string Sha256 { get; private set; } = "";
    public string Origin { get; private set; } = "";

    private OuiDatabase(DateTime built, string sources, string[] strings, Entry[] entries,
                        Dictionary<ulong, int> t24, Dictionary<ulong, int> t28, Dictionary<ulong, int> t36)
    {
        BuiltUtc = built; Sources = sources; _strings = strings; _entries = entries; _t24 = t24; _t28 = t28; _t36 = t36;
    }

    // ── Loading ───────────────────────────────────────────────────────────────

    private static OuiDatabase? _shared;
    private static readonly Lock _gate = new();

    /// <summary>The database in use: a newer downloaded copy if present, otherwise the one built into the app.</summary>
    public static OuiDatabase Shared
    {
        get
        {
            lock (_gate) return _shared ??= LoadBest();
        }
    }

    /// <summary>
    /// Where this app keeps a newer, downloaded copy of the database (see <see cref="OuiBuilder.UpdateUserDatabaseAsync"/>).
    /// Each app sets its own folder at startup; null = only the built-in copy is used.
    /// </summary>
    public static string? UserDbPath { get; set; }

    public static void Reload() { lock (_gate) _shared = LoadBest(); }

    private static OuiDatabase LoadBest()
    {
        var builtIn = LoadEmbedded();
        try
        {
            if (UserDbPath is { } path && File.Exists(path))
            {
                var user = LoadFile(path);
                if (user.BuiltUtc > builtIn.BuiltUtc) return user;
            }
        }
        catch { /* a damaged download never stops the app: fall back to the built-in copy */ }
        return builtIn;
    }

    public static OuiDatabase LoadEmbedded()
    {
        using var s = typeof(OuiDatabase).Assembly.GetManifestResourceStream("DOrlos.Network.oui.db")
                      ?? throw new InvalidOperationException("The built-in MAC database is missing.");
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        var db = Load(ms.ToArray());
        db.Origin = "Built in";
        return db;
    }

    public static OuiDatabase LoadFile(string path)
    {
        var db = Load(File.ReadAllBytes(path));
        db.Origin = "Updated copy";
        return db;
    }

    public static OuiDatabase Load(byte[] compressed)
    {
        using var br = new BinaryReader(new BrotliStream(new MemoryStream(compressed), CompressionMode.Decompress));
        if (new string(br.ReadChars(Magic.Length)) != Magic) throw new InvalidDataException("Not a MAC maker database.");
        var built = new DateTime(br.ReadInt64(), DateTimeKind.Utc);
        var sources = br.ReadString();

        var strings = new string[br.ReadInt32()];
        for (int i = 0; i < strings.Length; i++) strings[i] = br.ReadString();

        var entries = new List<Entry>(64_000);
        var tables = new Dictionary<int, Dictionary<ulong, int>>();
        foreach (int bits in new[] { 24, 28, 36 })
        {
            int n = br.ReadInt32();
            var t = new Dictionary<ulong, int>(n);
            for (int i = 0; i < n; i++)
            {
                ulong prefix = br.ReadUInt64();
                var e = new Entry(br.ReadInt32(), br.ReadInt32(), br.ReadInt32(), (DeviceType)br.ReadByte(), br.ReadByte(), bits);
                t[prefix] = entries.Count;
                entries.Add(e);
            }
            tables[bits] = t;
        }
        var db = new OuiDatabase(built, sources, strings, entries.ToArray(), tables[24], tables[28], tables[36]);
        db.Sha256 = Convert.ToHexString(SHA256.HashData(compressed)).ToLowerInvariant();
        return db;
    }

    // ── Lookup ────────────────────────────────────────────────────────────────

    /// <summary>Longest-prefix lookup of a 48-bit MAC address.</summary>
    public OuiInfo? Lookup(ulong mac)
    {
        if (_t36.TryGetValue(mac >> 12, out int i) || _t28.TryGetValue(mac >> 20, out i) || _t24.TryGetValue(mac >> 24, out i))
            return ToInfo(_entries[i]);
        return null;
    }

    public OuiInfo? Lookup(string mac) => MacAddress.TryParse(mac, out var m) ? Lookup(m) : null;

    /// <summary>Looks up a partial prefix such as "00:1B:C5" or "001BC50". Accepts 6 to 12 hex digits.</summary>
    public OuiInfo? LookupPrefix(string text)
    {
        var hex = new string(text.Where(char.IsAsciiHexDigit).ToArray());
        if (hex.Length < 6) return null;
        if (hex.Length > 12) hex = hex[..12];
        ulong v = ulong.Parse(hex.PadRight(12, '0'), NumberStyles.HexNumber);
        return Lookup(v);
    }

    /// <summary>Every block registered to vendors whose name contains the text (for the MAC lookup page).</summary>
    public IEnumerable<(string Prefix, OuiInfo Info)> Search(string text, int max = 500)
    {
        if (string.IsNullOrWhiteSpace(text)) yield break;
        int found = 0;
        foreach (var (bits, table) in new[] { (24, _t24), (28, _t28), (36, _t36) })
        {
            foreach (var (prefix, idx) in table)
            {
                var e = _entries[idx];
                if (_strings[e.Long].Contains(text, StringComparison.OrdinalIgnoreCase) ||
                    _strings[e.Short].Contains(text, StringComparison.OrdinalIgnoreCase))
                {
                    yield return (FormatPrefix(prefix, bits), ToInfo(e));
                    if (++found >= max) yield break;
                }
            }
        }
    }

    public static string FormatPrefix(ulong prefix, int bits)
    {
        int digits = bits / 4;
        var hex = prefix.ToString("X").PadLeft(digits, '0');
        var pairs = Enumerable.Range(0, (digits + 1) / 2).Select(i => hex.Substring(i * 2, Math.Min(2, digits - i * 2)));
        return string.Join(":", pairs) + (bits == 24 ? "" : $"/{bits}");
    }

    private OuiInfo ToInfo(Entry e) => new(
        _strings[e.Long], _strings[e.Short], _strings[e.Country], (OuiBlock)((e.Flags >> 2) & 7), e.Bits,
        e.Type, (e.Flags & 2) != 0, (e.Flags & 1) != 0);

    public IReadOnlyDictionary<DeviceType, int> CountByType() =>
        _entries.GroupBy(e => e.Type).ToDictionary(g => g.Key, g => g.Count());
}

/// <summary>MAC address helpers (48-bit addresses held in the low bits of a ulong).</summary>
public static class MacAddress
{
    public static bool TryParse(string? text, out ulong mac)
    {
        mac = 0;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var hex = new string(text.Where(char.IsAsciiHexDigit).ToArray());
        if (hex.Length != 12) return false;
        mac = ulong.Parse(hex, NumberStyles.HexNumber);
        return true;
    }

    public static ulong FromBytes(ReadOnlySpan<byte> b)
    {
        ulong v = 0;
        for (int i = 0; i < 6; i++) v = v << 8 | b[i];
        return v;
    }

    public static byte[] ToBytes(ulong mac) => Enumerable.Range(0, 6).Select(i => (byte)(mac >> (40 - 8 * i))).ToArray();

    public static string Format(ulong mac, string sep = ":") =>
        string.Join(sep, ToBytes(mac).Select(b => b.ToString("X2")));

    /// <summary>The "locally administered" bit: set on phones/PCs using a private (randomized) Wi-Fi address.</summary>
    public static bool IsLocallyAdministered(ulong mac) => ((mac >> 40) & 0x02) != 0;

    public static bool IsMulticast(ulong mac) => ((mac >> 40) & 0x01) != 0;

    public static bool IsUsable(ulong mac) => mac != 0 && mac != 0xFFFFFFFFFFFF && !IsMulticast(mac);
}
