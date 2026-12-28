using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace DOrlos.Network;

/// <summary>
/// Builds the offline MAC database by merging:
///   • the five official IEEE registries (MA-L, MA-M, MA-S, IAB, CID): the authoritative source
///   • Wireshark's "manuf" file: adds short names and a few well-known ranges
///   • runZero's mac-tracker (MIT): every IEEE add, change and delete since about 1998, so blocks IEEE has
///     withdrawn still get their last owner's name
/// Names are cleaned and SHOUTING CAPS registry names are turned into readable names,
/// and every block gets a likely device type from <see cref="VendorRules"/>.
/// </summary>
public static partial class OuiBuilder
{
    public sealed record SourceFile(string Name, string Url);

    public static readonly SourceFile[] Sources =
    [
        new("IEEE MA-L", "https://standards-oui.ieee.org/oui/oui.csv"),
        new("IEEE MA-M", "https://standards-oui.ieee.org/oui28/mam.csv"),
        new("IEEE MA-S", "https://standards-oui.ieee.org/oui36/oui36.csv"),
        new("IEEE IAB", "https://standards-oui.ieee.org/iab/iab.csv"),
        new("IEEE CID", "https://standards-oui.ieee.org/cid/cid.csv"),
        new("Wireshark manuf", "https://www.wireshark.org/download/automated/data/manuf.gz"),
        new("mac-tracker", "https://raw.githubusercontent.com/runZeroInc/mac-tracker/refs/heads/main/data/macs.json"),
    ];

    /// <summary>Default guest NIC prefixes of emulators that never registered one (from each project's own documentation).</summary>
    private static readonly (ulong Prefix, string Name)[] VirtualNics =
    [
        (0x525400, "QEMU / KVM virtual NIC"),
        (0xB0C420, "Bochs virtual NIC"),
        (0xDEADCA, "PearPC virtual NIC"),
        (0x00FFD1, "Cooperative Linux virtual NIC"),
    ];

    private sealed class Rec
    {
        public string? Ieee, History, WsLong, WsShort, Country;
        public OuiBlock Block = OuiBlock.Other;
        public bool Private;
        public DeviceType? Type;
    }

    public sealed record BuildResult(byte[] Data, int Entries, string Summary);

    // ── Download ──────────────────────────────────────────────────────────────

    /// <summary>Downloads every source. Sources that fail are skipped (the IEEE MA-L list is required).</summary>
    public static async Task<Dictionary<string, byte[]>> DownloadAsync(IProgress<string>? progress, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(90) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) DOrlosMultiNetScanner/1.0");
        var result = new Dictionary<string, byte[]>();
        foreach (var src in Sources)
        {
            progress?.Report($"Downloading {src.Name}…");
            try
            {
                result[src.Name] = await http.GetByteArrayAsync(src.Url, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                progress?.Report($"Skipped {src.Name}: {ex.Message}");
            }
        }
        if (!result.ContainsKey("IEEE MA-L")) throw new InvalidOperationException("Couldn't download the IEEE registry. Check the internet connection and try again.");
        return result;
    }

    // ── Build ─────────────────────────────────────────────────────────────────

    public static BuildResult Build(Dictionary<string, byte[]> files, DateTime? builtUtc = null)
    {
        var map = new Dictionary<(int Bits, ulong Prefix), Rec>();
        Rec Get(int bits, ulong prefix)
        {
            if (!map.TryGetValue((bits, prefix), out var r)) map[(bits, prefix)] = r = new Rec();
            return r;
        }
        var counts = new List<string>();

        foreach (var (name, block) in new[] { ("IEEE MA-L", OuiBlock.MaL), ("IEEE MA-M", OuiBlock.MaM), ("IEEE MA-S", OuiBlock.MaS), ("IEEE IAB", OuiBlock.Iab), ("IEEE CID", OuiBlock.Cid) })
        {
            if (!files.TryGetValue(name, out var bytes)) continue;
            int n = 0;
            foreach (var row in Csv(Encoding.UTF8.GetString(bytes)).Skip(1))
            {
                if (row.Count < 3 || !TryHexPrefix(row[1], out int bits, out ulong prefix)) continue;
                var r = Get(bits, prefix);
                var org = Clean(row[2]);
                r.Block = block;
                if (org.Equals("Private", StringComparison.OrdinalIgnoreCase)) r.Private = true;
                // A few blocks are listed more than once (08:00:30 has three owners): keep every name.
                else if (r.Ieee == null) r.Ieee = org;
                else if (!r.Ieee.Split(" / ").Any(x => Normalize(x) == Normalize(org))) r.Ieee += " / " + org;
                r.Country ??= CountryFromAddress(row.Count > 3 ? row[3] : "");
                n++;
            }
            counts.Add($"{name}: {n:N0}");
        }

        if (files.TryGetValue("Wireshark manuf", out var manuf))
        {
            var text = manuf.Length > 2 && manuf[0] == 0x1F && manuf[1] == 0x8B
                ? new StreamReader(new GZipStream(new MemoryStream(manuf), CompressionMode.Decompress)).ReadToEnd()
                : Encoding.UTF8.GetString(manuf);
            int n = 0;
            foreach (var line in text.Split('\n'))
            {
                if (line.Length == 0 || line[0] == '#') continue;
                var cols = line.Split('\t');
                if (cols.Length < 2) continue;
                var pfx = cols[0].Trim();
                int bits = 24;
                int slash = pfx.IndexOf('/');
                if (slash > 0) { bits = int.Parse(pfx[(slash + 1)..], CultureInfo.InvariantCulture); pfx = pfx[..slash]; }
                if (bits is not (24 or 28 or 36)) continue;
                var hex = new string(pfx.Where(char.IsAsciiHexDigit).ToArray()).PadRight(12, '0');
                ulong prefix = ulong.Parse(hex, NumberStyles.HexNumber) >> (48 - bits);
                var r = Get(bits, prefix);
                r.WsShort = Clean(cols[1]);
                if (cols.Length > 2 && cols[2].Trim().Length > 0) r.WsLong = Clean(cols[2]);
                n++;
            }
            counts.Add($"Wireshark: {n:N0}");
        }

        // mac-tracker: { "001A2B000000/24": [ { "d": date, "t": "add"|"change"|"delete", "o": owner, ... }, ... ] }.
        // The last record that names an owner is used, so a block IEEE has since deleted keeps the name it last had.
        if (files.TryGetValue("mac-tracker", out var mt))
        {
            int n = 0;
            using var doc = System.Text.Json.JsonDocument.Parse(mt);
            foreach (var block in doc.RootElement.EnumerateObject())
            {
                var key = block.Name;
                int slash = key.IndexOf('/');
                if (slash < 0 || !int.TryParse(key[(slash + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out int bits) || bits is not (24 or 28 or 36)) continue;
                var hex = key[..slash];
                if (hex.Length < bits / 4 || !ulong.TryParse(hex[..(bits / 4)], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong prefix)) continue;
                string? owner = null;
                foreach (var rec in block.Value.EnumerateArray())
                    if (rec.TryGetProperty("o", out var o) && o.GetString() is { Length: > 0 } name) owner = Clean(name);
                if (owner == null) continue;
                var r = Get(bits, prefix);
                if (owner.Equals("Private", StringComparison.OrdinalIgnoreCase)) r.Private = true;
                else r.History = owner;
                n++;
            }
            counts.Add($"mac-tracker: {n:N0}");
        }

        // Virtual NICs: the default prefixes these emulators give a guest. None is an IEEE registration
        // (QEMU's 52:54:00 even has the locally administered bit set), so no public registry lists them.
        foreach (var (prefix, name) in VirtualNics)
        {
            var r = Get(24, prefix);
            if (r.Ieee != null || r.History != null) continue;
            r.Ieee = name; r.Type = DeviceType.VirtualMachine;
        }

        // Strings are de-duplicated into one table.
        var strings = new List<string> { "" };
        var index = new Dictionary<string, int>(StringComparer.Ordinal) { [""] = 0 };
        int Str(string? s)
        {
            s ??= "";
            if (!index.TryGetValue(s, out int i)) { i = strings.Count; strings.Add(s); index[s] = i; }
            return i;
        }

        var rows = new List<(int Bits, ulong Prefix, int Long, int Short, int Country, DeviceType Type, byte Flags)>(map.Count);
        foreach (var ((bits, prefix), r) in map)
        {
            var longName = PickName(r);
            if (longName.Length == 0) longName = r.Private ? "Private (registered, owner not listed)" : r.WsShort ?? "";
            if (longName.Length == 0) continue;
            var shortName = MakeShort(longName);
            var (type, strong) = r.Type is { } fixedType ? (fixedType, true) : VendorRules.Classify(longName);
            byte flags = (byte)((r.Private ? 1 : 0) | (strong ? 2 : 0) | ((int)r.Block << 2));
            rows.Add((bits, prefix, Str(longName), Str(shortName), Str(CountryName(r.Country)), type, flags));
        }

        var built = builtUtc ?? DateTime.UtcNow;
        var summary = string.Join(" · ", counts);
        using var ms = new MemoryStream();
        using (var bz = new BrotliStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
        using (var bw = new BinaryWriter(bz, Encoding.UTF8))
        {
            bw.Write(OuiDatabase.Magic.ToCharArray());
            bw.Write(built.Ticks);
            bw.Write(summary);
            bw.Write(strings.Count);
            foreach (var s in strings) bw.Write(s);
            foreach (int bits in new[] { 24, 28, 36 })
            {
                var part = rows.Where(r => r.Bits == bits).OrderBy(r => r.Prefix).ToList();
                bw.Write(part.Count);
                foreach (var r in part)
                {
                    bw.Write(r.Prefix); bw.Write(r.Long); bw.Write(r.Short); bw.Write(r.Country); bw.Write((byte)r.Type); bw.Write(r.Flags);
                }
            }
        }
        return new BuildResult(ms.ToArray(), rows.Count, summary);
    }

    /// <summary>Downloads, builds and installs an updated database for this user. Returns the new entry count.</summary>
    public static async Task<BuildResult> UpdateUserDatabaseAsync(IProgress<string>? progress, CancellationToken ct)
    {
        var files = await DownloadAsync(progress, ct);
        progress?.Report("Merging and indexing…");
        var result = await Task.Run(() => Build(files), ct);
        OuiDatabase.Load(result.Data); // validate before installing
        var userPath = OuiDatabase.UserDbPath ?? throw new InvalidOperationException("This app doesn't keep a downloaded MAC database (OuiDatabase.UserDbPath isn't set).");
        Directory.CreateDirectory(Path.GetDirectoryName(userPath)!);
        var tmp = userPath + ".tmp";
        await File.WriteAllBytesAsync(tmp, result.Data, ct);
        File.Move(tmp, userPath, overwrite: true);
        OuiDatabase.Reload();
        return result;
    }

    // ── Name cleaning ─────────────────────────────────────────────────────────

    /// <summary>
    /// Official IEEE spelling first, then the last name mac-tracker recorded for the block. ALL-CAPS registry names are made readable with
    /// <see cref="SmartCase"/>, which keeps acronyms (TP-LINK → TP-Link, RCH SPA → RCH SpA). Wireshark's long names are
    /// mechanically title-cased ("Tp-Link", "Rch Spa"), so they are only used when no other source has the block.
    /// </summary>
    private static string PickName(Rec r)
    {
        var official = new[] { r.Ieee, r.History }.FirstOrDefault(s => !string.IsNullOrWhiteSpace(s));
        if (official != null) return IsShouting(official) ? SmartCase(official) : official;
        return r.WsLong ?? "";
    }

    private static string Normalize(string s) => new string(s.Where(char.IsLetterOrDigit).ToArray()).ToUpperInvariant();

    private static bool IsShouting(string s)
    {
        int upper = s.Count(char.IsUpper), lower = s.Count(char.IsLower);
        return upper >= 4 && lower == 0;
    }

    private static readonly HashSet<string> SmallWords = new(StringComparer.OrdinalIgnoreCase)
        { "AND", "OF", "THE", "FOR", "DE", "DA", "DO", "DI", "DEL", "LA", "LE", "EL", "Y", "E", "UND", "ET" };
    private static readonly Dictionary<string, string> Fixed = new(StringComparer.OrdinalIgnoreCase)
    {
        ["LTD"] = "Ltd", ["LTDA"] = "Ltda", ["INC"] = "Inc", ["CO"] = "Co", ["CORP"] = "Corp", ["GMBH"] = "GmbH",
        ["LLC"] = "LLC", ["PLC"] = "PLC", ["PTE"] = "Pte", ["PVT"] = "Pvt", ["PTY"] = "Pty", ["BHD"] = "Bhd",
        ["SDN"] = "Sdn", ["KG"] = "KG", ["AG"] = "AG", ["SA"] = "SA", ["SL"] = "SL", ["SRL"] = "Srl", ["SPA"] = "SpA",
        ["BV"] = "BV", ["NV"] = "NV", ["AB"] = "AB", ["AS"] = "AS", ["OY"] = "Oy", ["SAS"] = "SAS", ["KK"] = "KK",
        ["JSC"] = "JSC", ["OOO"] = "OOO", ["ZAO"] = "ZAO", ["ULC"] = "ULC", ["LP"] = "LP", ["LLP"] = "LLP",
        ["TECH"] = "Tech", ["TECHNOLOGY"] = "Technology", ["ELECTRONICS"] = "Electronics", ["NETWORKS"] = "Networks",
        ["CERN"] = "CERN", ["IOT"] = "IoT", ["WIFI"] = "WiFi", ["TV"] = "TV", ["USA"] = "USA", ["UK"] = "UK", ["IT"] = "IT",
    };

    /// <summary>"SHENZHEN BILIAN ELECTRONIC CO.,LTD" → "Shenzhen Bilian Electronic Co.,Ltd". Short tokens (≤3 letters) are kept as acronyms.</summary>
    public static string SmartCase(string s)
    {
        bool first = true;
        return Regex.Replace(s, "[A-Za-z]+", m =>
        {
            var w = m.Value;
            string r;
            if (Fixed.TryGetValue(w, out var f)) r = f;
            else if (!first && SmallWords.Contains(w)) r = w.ToLowerInvariant();
            else if (w.Length <= 3) r = w.ToUpperInvariant();
            else r = char.ToUpperInvariant(w[0]) + w[1..].ToLowerInvariant();
            first = false;
            return r;
        });
    }

    private static readonly Regex LegalSuffix = new(
        @"[\s,\.]*\b(Co\.?,?\s*Ltd\.?|Company\s+Limited|Co\.?|Ltd\.?|Limited|Inc\.?|Incorporated|Corp\.?|Corporation|LLC|L\.L\.C\.|GmbH(\s*&\s*Co\.?\s*KG)?|AG|S\.?A\.?S?|S\.?p\.?A\.?|S\.?r\.?l\.?|B\.?V\.?|N\.?V\.?|A/S|AB|Oy|Pty|Pte|Pvt|Sdn\.?\s*Bhd\.?|PLC|KK|K\.K\.|JSC|OOO|LP|LLP|ULC|SL|SE)\b\.?\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly HashSet<string> PlaceWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "Shenzhen", "Guangzhou", "Beijing", "Shanghai", "Hangzhou", "Zhejiang", "Jiangsu", "Dongguan", "Xiamen", "Suzhou", "Fujian",
        "Guangdong", "Sichuan", "Chengdu", "Wuhan", "Ningbo", "Qingdao", "Tianjin", "Nanjing", "Hefei", "Zhuhai", "Foshan", "Huizhou",
        "Zhongshan", "Changsha", "Chongqing", "Xi'an", "Jinan", "Shandong", "Hunan", "Hubei", "Anhui", "Henan", "Hebei", "Liaoning",
    };

    /// <summary>"Hangzhou Hikvision Digital Technology Co.,Ltd." → "Hikvision Digital Technology"; "Cisco Systems, Inc" → "Cisco Systems".</summary>
    public static string MakeShort(string name)
    {
        var s = name;
        for (int i = 0; i < 4; i++)
        {
            var t = LegalSuffix.Replace(s, "").TrimEnd(' ', ',', '.', '-');
            if (t == s || t.Length < 2) break;
            s = t;
        }
        var words = s.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        while (words.Count > 1 && PlaceWords.Contains(words[0].TrimEnd(','))) words.RemoveAt(0);
        if (words.Count > 4) words = words.Take(4).ToList();
        var result = string.Join(' ', words).TrimEnd(',', '.', '&', '-', ' ');
        return result.Length == 0 ? name : result;
    }

    internal static string Clean(string s)
    {
        s = Regex.Replace(s.Replace(' ', ' ').Trim().Trim('"'), @"\s+", " ");
        return s.TrimEnd(',', ' ');
    }

    private static string? CountryFromAddress(string address)
    {
        // IEEE addresses end "... <state> <country> <postcode>", but some repeat the city and state after the
        // country ("...NY US New York NY 10017"), so the last two-letter token can be a US state, and states like
        // CA/IN/DE/GA are also country codes. Only real ISO codes count, and a trailing US state means US.
        var codes = Regex.Split(address.Trim().ToUpperInvariant(), @"[\s,]+")
                         .Where(t => t.Length == 2 && t.All(c => c is >= 'A' and <= 'Z') && IsRegion(t)).ToList();
        if (codes.Count == 0) return null;
        var last = codes[^1];
        return UsStates.Contains(last) && codes.Contains("US") ? "US" : last;
    }

    private static readonly HashSet<string> UsStates =
    [
        "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "FL", "GA", "HI", "ID", "IL", "IN", "IA", "KS", "KY", "LA", "ME", "MD",
        "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH", "NJ", "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI", "SC",
        "SD", "TN", "TX", "UT", "VT", "VA", "WA", "WV", "WI", "WY", "DC",
    ];

    private static bool IsRegion(string code)
    {
        try { _ = new RegionInfo(code); return true; } catch (ArgumentException) { return false; }
    }

    private static string CountryName(string? code)
    {
        if (string.IsNullOrEmpty(code)) return "";
        try { return new RegionInfo(code).EnglishName; } catch { return code; }
    }

    private static bool TryHexPrefix(string text, out int bits, out ulong prefix)
    {
        var hex = new string(text.Where(char.IsAsciiHexDigit).ToArray());
        bits = hex.Length * 4;
        prefix = 0;
        if (bits is not (24 or 28 or 36)) return false;
        prefix = ulong.Parse(hex, NumberStyles.HexNumber);
        return true;
    }

    /// <summary>RFC 4180 CSV reader (quoted fields, doubled quotes, line breaks inside quotes).</summary>
    internal static IEnumerable<List<string>> Csv(string text)
    {
        var row = new List<string>();
        var field = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (quoted)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"') { field.Append('"'); i++; }
                    else quoted = false;
                }
                else field.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { row.Add(field.ToString()); field.Clear(); }
            else if (c == '\n' || c == '\r')
            {
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
                row.Add(field.ToString()); field.Clear();
                if (row.Count > 1 || row[0].Length > 0) yield return row;
                row = new List<string>();
            }
            else field.Append(c);
        }
        if (field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); yield return row; }
    }
}
