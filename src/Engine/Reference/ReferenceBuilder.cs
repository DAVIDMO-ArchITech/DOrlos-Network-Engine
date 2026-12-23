using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace DOrlos.Network;

/// <summary>
/// Builds the reference database (reference.db) from:
/// <list type="bullet">
/// <item>the IANA Service Name and Port Number Registry (CSV, downloaded by the builder tool),</item>
/// <item>the engine's own data files in src/Engine/Data: ports-known.jsonl, port-lists.json, brands.jsonl, devices.jsonl,</item>
/// <item>research batches in the same formats (data-intake/), which replace the seed rows for the ports they cover.</item>
/// </list>
/// Every row is checked against the research brief's rules first; any error stops the build.
/// </summary>
public static class ReferenceBuilder
{
    public const int SchemaVersion = 1;
    public const string IanaPortsUrl = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv";

    public static readonly string[] Categories =
    [
        "web", "remote-access", "file-sharing", "mail", "directory-auth", "database", "network-mgmt", "network-service",
        "discovery", "vpn", "voip", "camera", "printer", "media", "smart-home", "gaming", "industrial", "building", "medical",
        "server-mgmt", "virtualization", "storage", "messaging", "dev-tools", "remote-mgmt-tool", "malware", "other",
    ];
    public static readonly string[] Confidences = ["documented", "advisory", "observed", "community", "seed"];
    public static readonly string[] Lists = ["server-list", "quick", "standard", "deep"];
    public static readonly string[] SignalKinds =
        ["oui_vendors", "mdns", "upnp", "snmp_enterprise", "snmp_sysdescr", "http", "tls", "ssh", "dhcp_vendor_class", "hostname", "discovery", "snmp_objectid"];
    public static readonly string[] ModelStatus = ["current", "end-of-sale", "end-of-support"];
    public static readonly string[] TalkAccess = ["none", "read-only", "login", "sends"];

    /// <summary>The inputs. Text of each JSON Lines file; null or empty means "none".</summary>
    public sealed record Inputs(
        byte[] IanaCsv,
        string PortsKnown,
        string PortLists,
        string Brands,
        string Devices,
        IReadOnlyList<(string Name, string PortsKnown, string Devices)> Intake,
        string? EnterpriseNumbers = null);

    public sealed record Result(bool Ok, IReadOnlyList<string> Errors, IReadOnlyList<string> Warnings, IReadOnlyDictionary<string, int> Counts);

    // ── Rows read from the files ──────────────────────────────────────────────

    private sealed record KnownPort(string File, int Line, int Port, int PortEnd, string Proto, int Rank, string Service, string Short,
        string Category, string[] Devices, string Risk, string Confidence, string Source, string Notes, string[] Suggest, string? Iana);

    private sealed record IanaPort(int Port, int PortEnd, string Proto, string Name, string Description, string Notes);

    public static Result Build(Inputs inputs, string outputPath, DateTime? builtUtc = null)
    {
        var errors = new List<string>();
        var warnings = new List<string>();
        var deviceTypes = Enum.GetValues<DeviceType>().Where(t => t != DeviceType.ThisComputer)
                              .ToDictionary(t => t.ToString(), t => DeviceTypes.Name(t), StringComparer.Ordinal);

        // Known ports: the seed, then each intake batch replaces the seed for the port + protocol pairs it covers.
        var seed = ReadKnownPorts("ports-known.jsonl", inputs.PortsKnown, deviceTypes, errors, warnings);
        var known = new List<KnownPort>(seed);
        foreach (var batch in inputs.Intake)
        {
            var rows = ReadKnownPorts(batch.Name, batch.PortsKnown, deviceTypes, errors, warnings);
            var covered = rows.Select(r => (r.Port, r.Proto)).ToHashSet();
            known.RemoveAll(r => r.File == "ports-known.jsonl" && covered.Contains((r.Port, r.Proto)));
            known.AddRange(rows);
        }
        CheckKnownPorts(known, errors);

        var iana = ReadIana(inputs.IanaCsv, out var serviceNames, errors);

        var devices = new List<JsonElement>();
        devices.AddRange(ReadLines("devices.jsonl", inputs.Devices, errors));
        foreach (var batch in inputs.Intake) devices.AddRange(ReadLines(batch.Name + " devices", batch.Devices, errors));
        CheckDevices(devices, deviceTypes, errors);

        var lists = ReadPortLists(inputs.PortLists, errors);
        var brands = ReadLines("brands.jsonl", inputs.Brands, errors);

        if (errors.Count > 0) return new Result(false, errors, warnings, new Dictionary<string, int>());

        // ── Write ──
        if (File.Exists(outputPath)) File.Delete(outputPath);
        var counts = new Dictionary<string, int>();
        using (var db = new SqliteConnection($"Data Source={outputPath};Pooling=False"))
        {
            db.Open();
            Exec(db, ReadSchema());
            using var tx = db.BeginTransaction();
            var sources = new Dictionary<string, long>(StringComparer.Ordinal);
            long Source(string url, string? title = null)
            {
                if (sources.TryGetValue(url, out var id)) return id;
                id = Insert(db, tx, "INSERT INTO source(url,title) VALUES($u,$t)", ("$u", url), ("$t", (object?)title ?? DBNull.Value));
                return sources[url] = id;
            }

            foreach (var (code, name) in deviceTypes)
                Insert(db, tx, "INSERT INTO device_type(code,name) VALUES($c,$n)", ("$c", code), ("$n", name));

            // Ports: known rows first (they choose the best-known), then the IANA rows they don't already cover.
            long ianaSource = Source(IanaPortsUrl, "IANA Service Name and Transport Protocol Port Number Registry");
            var knownByKey = known.GroupBy(k => (k.Port, k.Proto)).ToDictionary(g => g.Key, g => g.ToList());
            var ianaByKey = iana.GroupBy(i => (i.Port, i.Proto)).ToDictionary(g => g.Key, g => g.ToList());
            int nKnown = 0, nIana = 0;
            foreach (var key in knownByKey.Keys.Union(ianaByKey.Keys).OrderBy(k => k.Port).ThenBy(k => k.Proto))
            {
                var mine = knownByKey.GetValueOrDefault(key) ?? [];
                var theirs = new List<IanaPort>(ianaByKey.GetValueOrDefault(key) ?? []);
                int rank = 0;
                foreach (var k in mine.OrderBy(k => k.Rank))
                {
                    // A known row that names the IANA service (or has the same name) absorbs that IANA row.
                    var match = theirs.FirstOrDefault(i => k.Iana is { } n ? i.Name.Equals(n, StringComparison.OrdinalIgnoreCase)
                                                                          : SameName(i.Name, k.Short) || SameName(i.Name, k.Service));
                    if (match is not null) theirs.Remove(match);
                    long id = Insert(db, tx,
                        "INSERT INTO port_service(port,port_end,proto,rank,service,short,description,category,origin,official,iana_name,risk,confidence,source_id,notes) " +
                        "VALUES($p,$e,$pr,$r,$s,$sh,$d,$c,'known',$o,$in,$ri,$cf,$src,$n)",
                        ("$p", k.Port), ("$e", k.PortEnd), ("$pr", k.Proto), ("$r", ++rank), ("$s", k.Service), ("$sh", k.Short),
                        ("$d", match?.Description ?? ""), ("$c", k.Category), ("$o", match is null ? 0 : 1),
                        ("$in", (object?)match?.Name ?? k.Iana ?? (object)DBNull.Value), ("$ri", k.Risk), ("$cf", k.Confidence),
                        ("$src", Source(k.Source)), ("$n", k.Notes));
                    foreach (var d in k.Devices) Insert(db, tx, "INSERT OR IGNORE INTO port_service_device VALUES($i,$d)", ("$i", id), ("$d", d));
                    foreach (var l in k.Suggest) Insert(db, tx, "INSERT OR IGNORE INTO port_service_suggest VALUES($i,$l)", ("$i", id), ("$l", l));
                    nKnown++;
                }
                foreach (var i in theirs)
                {
                    Insert(db, tx,
                        "INSERT INTO port_service(port,port_end,proto,rank,service,short,description,category,origin,official,iana_name,risk,confidence,source_id,notes) " +
                        "VALUES($p,$e,$pr,$r,$s,$sh,$d,'other','iana',1,$in,'','registry',$src,$n)",
                        ("$p", i.Port), ("$e", i.PortEnd), ("$pr", i.Proto), ("$r", ++rank), ("$s", i.Description.Length > 0 ? i.Description : i.Name),
                        ("$sh", i.Name), ("$d", i.Description), ("$in", i.Name), ("$src", ianaSource), ("$n", i.Notes));
                    nIana++;
                }
            }
            counts["Known port services"] = nKnown;
            counts["IANA port services"] = nIana;

            foreach (var (name, (desc, protos)) in serviceNames)
                Insert(db, tx, "INSERT INTO service_name VALUES($n,$d,$p)", ("$n", name), ("$d", desc), ("$p", string.Join(",", protos)));
            counts["Service names"] = serviceNames.Count;

            int ord = 0;
            foreach (var (name, kind, title, hint, spec) in lists)
            {
                Insert(db, tx, "INSERT INTO port_list(name,kind,title,hint,spec,ord) VALUES($n,$k,$t,$h,$s,$o)",
                    ("$n", name), ("$k", kind), ("$t", title), ("$h", hint), ("$s", spec), ("$o", ord++));
                foreach (var (a, b) in PortLists.ParseRanges(spec))
                    Insert(db, tx, "INSERT OR IGNORE INTO port_list_entry VALUES($l,$a,$b)", ("$l", name), ("$a", a), ("$b", b));
            }
            counts["Port lists"] = lists.Count;

            // Brands and their SNMP enterprise numbers.
            var brandIds = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            long Brand(string name, string? usual = null)
            {
                if (brandIds.TryGetValue(name, out var id)) return id;
                id = Insert(db, tx, "INSERT INTO brand(name,usual_type) VALUES($n,$u)", ("$n", name), ("$u", (object?)usual ?? DBNull.Value));
                return brandIds[name] = id;
            }
            foreach (var b in brands)
            {
                long id = Brand(Str(b, "brand"), StrOrNull(b, "usual_type"));
                if (b.TryGetProperty("enterprise", out var ent))
                    Insert(db, tx, "INSERT OR IGNORE INTO brand_enterprise VALUES($e,$b,$l,$p)", ("$e", ent.GetInt32()), ("$b", id),
                        ("$l", Str(b, "label")), ("$p", (object?)StrOrNull(b, "profile") ?? DBNull.Value));
            }

            // Device families.
            foreach (var d in devices)
            {
                string id = Str(d, "id");
                Insert(db, tx, "INSERT INTO device_family VALUES($i,$b,$t,$f,$d,$m,$fr,$c,$s,$n)",
                    ("$i", id), ("$b", Brand(Str(d, "vendor"))), ("$t", Str(d, "type")), ("$f", Str(d, "family")), ("$d", Str(d, "description")),
                    ("$m", Str(d, "manage")), ("$fr", d.TryGetProperty("fragile", out var fr) && fr.ValueKind == JsonValueKind.True ? 1 : 0),
                    ("$c", Str(d, "confidence")), ("$s", Source(Str(d, "source"))), ("$n", Str(d, "notes")));
                foreach (var kind in SignalKinds)
                    foreach (var v in Values(d, kind))
                        Insert(db, tx, "INSERT OR IGNORE INTO device_signal VALUES($i,$k,$v)", ("$i", id), ("$k", kind == "oui_vendors" ? "oui_vendor" : kind), ("$v", v));
                if (d.TryGetProperty("models", out var models) && models.ValueKind == JsonValueKind.Array)
                    foreach (var m in models.EnumerateArray())
                        Insert(db, tx, "INSERT OR IGNORE INTO device_model VALUES($f,$o,$m,$d,$s)", ("$f", id), ("$o", Str(m, "oid")), ("$m", Str(m, "model")),
                            ("$d", (object?)StrOrNull(m, "description") ?? DBNull.Value), ("$s", (object?)StrOrNull(m, "status") ?? DBNull.Value));
                foreach (var proto in new[] { "tcp", "udp" })
                {
                    int n = 0;
                    foreach (var p in Values(d, "ports_" + proto))
                        Insert(db, tx, "INSERT OR IGNORE INTO device_port VALUES($i,$p,$pr,$o)", ("$i", id), ("$p", int.Parse(p)), ("$pr", proto), ("$o", n++));
                }
                int si = 0;
                foreach (var s in Values(d, "special")) Insert(db, tx, "INSERT INTO device_special VALUES($i,$o,$t)", ("$i", id), ("$o", si++), ("$t", s));
                if (d.TryGetProperty("talk", out var talk) && talk.ValueKind == JsonValueKind.Array)
                    foreach (var t in talk.EnumerateArray())
                    {
                        long tid = Insert(db, tx, "INSERT INTO device_talk(family_id,via,port,proto,access,where_,source_id,notes) VALUES($f,$v,$p,$pr,$a,$w,$s,$n)",
                            ("$f", id), ("$v", Str(t, "via")), ("$p", t.TryGetProperty("port", out var tp) && tp.ValueKind == JsonValueKind.Number ? tp.GetInt32() : DBNull.Value),
                            ("$pr", (object?)StrOrNull(t, "proto") ?? DBNull.Value), ("$a", Str(t, "access")), ("$w", Str(t, "where")),
                            ("$s", StrOrNull(t, "source") is { } ts ? Source(ts) : DBNull.Value), ("$n", Str(t, "notes")));
                        foreach (var g in Values(t, "gives")) Insert(db, tx, "INSERT OR IGNORE INTO device_talk_gives VALUES($t,$g)", ("$t", tid), ("$g", g));
                    }
            }
            int nEnt = 0;
            foreach (var line in (inputs.EnterpriseNumbers ?? "").Split('\n'))
            {
                var tab = line.IndexOf('\t');
                if (line.StartsWith('#') || tab <= 0 || !int.TryParse(line.AsSpan(0, tab), out int num)) continue;
                var org = line[(tab + 1)..].Trim();
                if (org.Length == 0) continue;
                Insert(db, tx, "INSERT OR IGNORE INTO snmp_enterprise VALUES($n,$o)", ("$n", num), ("$o", org));
                nEnt++;
            }
            counts["SNMP enterprise numbers"] = nEnt;
            counts["Brands"] = brandIds.Count;
            counts["Device families"] = devices.Count;

            var built = builtUtc ?? DateTime.UtcNow;
            foreach (var (k, v) in new[] { ("schema_version", SchemaVersion.ToString()), ("built_utc", built.ToString("O")),
                                           ("intake_batches", string.Join(", ", inputs.Intake.Select(b => b.Name))) })
                Insert(db, tx, "INSERT INTO meta VALUES($k,$v)", ("$k", k), ("$v", v));
            tx.Commit();
            Exec(db, "VACUUM;");
        }
        SqliteConnection.ClearAllPools();
        return new Result(true, errors, warnings, counts);
    }

    // ── Reading and checking ──────────────────────────────────────────────────

    private static List<KnownPort> ReadKnownPorts(string file, string text, Dictionary<string, string> deviceTypes, List<string> errors, List<string> warnings)
    {
        var rows = new List<KnownPort>();
        int line = 0;
        foreach (var raw in (text ?? "").Split('\n'))
        {
            line++;
            if (raw.Trim().Length == 0) continue;
            string where = $"{file} line {line}";
            JsonElement o;
            try { o = JsonDocument.Parse(raw).RootElement; }
            catch (JsonException ex) { errors.Add($"{where}: not valid JSON ({ex.Message})"); continue; }

            int port = Int(o, "port", -1), end = Int(o, "port_end", port), rank = Int(o, "rank", 0);
            string proto = Str(o, "proto"), service = Str(o, "service"), shortName = Str(o, "short"), cat = Str(o, "category"),
                   conf = Str(o, "confidence"), source = Str(o, "source");
            if (port is < 0 or > 65535) errors.Add($"{where}: port must be 0–65535");
            if (end < port || end > 65535) errors.Add($"{where}: port_end must be from port to 65535");
            if (proto is not ("tcp" or "udp")) errors.Add($"{where}: proto must be tcp or udp");
            if (rank < 1) errors.Add($"{where}: rank must be 1 or more");
            if (service.Length == 0) errors.Add($"{where}: service is required");
            if (shortName.Length == 0) errors.Add($"{where}: short is required");
            else if (shortName.Length > 16 && conf != "seed") warnings.Add($"{where}: short \"{shortName}\" is over 16 characters");
            if (!Categories.Contains(cat)) errors.Add($"{where}: category \"{cat}\" is not in the list");
            if (!Confidences.Contains(conf)) errors.Add($"{where}: confidence \"{conf}\" is not in the list");
            if (source.Length == 0) errors.Add($"{where}: source is required");
            var devs = Values(o, "devices").ToArray();
            foreach (var d in devs.Where(d => !deviceTypes.ContainsKey(d))) errors.Add($"{where}: device type \"{d}\" is not in the list");
            var suggest = Values(o, "suggest").ToArray();
            foreach (var s in suggest.Where(s => !Lists.Contains(s))) errors.Add($"{where}: suggest \"{s}\" is not one of {string.Join(", ", Lists)}");
            rows.Add(new KnownPort(file, line, port, end, proto, rank, service, shortName, cat, devs, Str(o, "risk"), conf, source,
                Str(o, "notes"), suggest, StrOrNull(o, "iana")));
        }
        return rows;
    }

    private static void CheckKnownPorts(List<KnownPort> rows, List<string> errors)
    {
        foreach (var g in rows.GroupBy(r => (r.Port, r.Proto)))
        {
            int ones = g.Count(r => r.Rank == 1);
            if (ones != 1) errors.Add($"port {g.Key.Port}/{g.Key.Proto}: needs exactly one rank 1 row (has {ones})");
            foreach (var d in g.GroupBy(r => r.Service, StringComparer.OrdinalIgnoreCase).Where(d => d.Count() > 1))
                errors.Add($"port {g.Key.Port}/{g.Key.Proto}: \"{d.Key}\" appears {d.Count()} times");
        }
    }

    private static readonly System.Text.RegularExpressions.Regex Oid = new(@"^1\.3\.6\.1\.4\.1(\.\d+)+$");

    private static void CheckDevices(List<JsonElement> rows, Dictionary<string, string> deviceTypes, List<string> errors)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in rows)
        {
            string id = Str(d, "id"), where = $"device \"{id}\"";
            if (id.Length == 0) { errors.Add("a device row has no id"); continue; }
            if (!ids.Add(id)) errors.Add($"{where}: id is used twice");
            foreach (var f in new[] { "type", "vendor", "family", "description", "confidence", "source" })
                if (Str(d, f).Length == 0) errors.Add($"{where}: {f} is required");
            if (!deviceTypes.ContainsKey(Str(d, "type"))) errors.Add($"{where}: type \"{Str(d, "type")}\" is not in the list");
            if (!Confidences.Contains(Str(d, "confidence"))) errors.Add($"{where}: confidence \"{Str(d, "confidence")}\" is not in the list");
            foreach (var proto in new[] { "ports_tcp", "ports_udp" })
                foreach (var p in Values(d, proto))
                    if (!int.TryParse(p, out int n) || n is < 0 or > 65535) errors.Add($"{where}: {proto} has \"{p}\", not a port");
            foreach (var o in Values(d, "snmp_objectid"))
                if (!Oid.IsMatch(o)) errors.Add($"{where}: snmp_objectid \"{o}\" is not a dotted enterprise OID");
            if (d.TryGetProperty("models", out var models) && models.ValueKind == JsonValueKind.Array)
                foreach (var m in models.EnumerateArray())
                {
                    if (!Oid.IsMatch(Str(m, "oid"))) errors.Add($"{where}: model \"{Str(m, "model")}\" has oid \"{Str(m, "oid")}\", not a dotted enterprise OID");
                    if (Str(m, "model").Length == 0) errors.Add($"{where}: a model has no name");
                    if (StrOrNull(m, "status") is { } st && !ModelStatus.Contains(st)) errors.Add($"{where}: model status \"{st}\" is not one of {string.Join(", ", ModelStatus)}");
                }
            if (d.TryGetProperty("talk", out var talk) && talk.ValueKind == JsonValueKind.Array)
                foreach (var t in talk.EnumerateArray())
                {
                    if (Str(t, "via").Length == 0) errors.Add($"{where}: a talk entry has no via");
                    if (!TalkAccess.Contains(Str(t, "access"))) errors.Add($"{where}: talk access \"{Str(t, "access")}\" is not one of {string.Join(", ", TalkAccess)}");
                }
        }
    }

    private static List<IanaPort> ReadIana(byte[] csv, out SortedDictionary<string, (string Desc, SortedSet<string> Protos)> names, List<string> errors)
    {
        names = new(StringComparer.OrdinalIgnoreCase);
        var rows = new List<IanaPort>();
        var all = OuiBuilder.Csv(Encoding.UTF8.GetString(csv)).ToList();
        if (all.Count < 2 || all[0].Count < 4 || all[0][0] != "Service Name" || all[0][1] != "Port Number")
        {
            errors.Add("The IANA file isn't the Service Name and Port Number Registry CSV.");
            return rows;
        }
        int unauthorized = all[0].IndexOf("Unauthorized Use Reported"), notes = all[0].IndexOf("Assignment Notes");
        foreach (var r in all.Skip(1))
        {
            if (r.Count < 4) continue;
            string name = r[0].Trim(), portText = r[1].Trim(), proto = r[2].Trim().ToLowerInvariant(), desc = Clean(r[3]);
            if (name.Length > 0)
            {
                if (!names.TryGetValue(name, out var e)) names[name] = e = (desc, new SortedSet<string>());
                else if (e.Desc.Length == 0 && desc.Length > 0) names[name] = e = (desc, e.Protos);
                if (proto.Length > 0) e.Protos.Add(proto);
            }
            if (name.Length == 0 || portText.Length == 0 || proto.Length == 0) continue;   // reserved / unassigned: the range covers them
            var dash = portText.IndexOf('-');
            if (!int.TryParse(dash > 0 ? portText[..dash] : portText, out int a)) continue;
            int b = dash > 0 && int.TryParse(portText[(dash + 1)..], out int bb) ? bb : a;
            var extra = new List<string>();
            if (unauthorized >= 0 && unauthorized < r.Count && r[unauthorized].Trim().Length > 0) extra.Add("Unauthorized use reported: " + Clean(r[unauthorized]));
            if (notes >= 0 && notes < r.Count && r[notes].Trim().Length > 0) extra.Add(Clean(r[notes]));
            rows.Add(new IanaPort(a, b, proto, name, desc, string.Join(" ", extra)));
        }
        return rows;
    }

    private static List<(string Name, string Kind, string Title, string Hint, string Spec)> ReadPortLists(string json, List<string> errors)
    {
        var lists = new List<(string, string, string, string, string)>();
        if (string.IsNullOrWhiteSpace(json)) return lists;
        try
        {
            foreach (var l in JsonDocument.Parse(json).RootElement.GetProperty("lists").EnumerateArray())
            {
                string name = Str(l, "name"), spec = Str(l, "ports");
                if (name.Length == 0 || spec.Length == 0) { errors.Add("port-lists.json: every list needs a name and ports"); continue; }
                try { _ = PortLists.ParseRanges(spec).ToList(); }
                catch (FormatException ex) { errors.Add($"port-lists.json \"{name}\": {ex.Message}"); continue; }
                string kind = Str(l, "kind") is { Length: > 0 } k ? k : name == "server" ? "server" : "preset";
                if (kind is not ("preset" or "server" or "probe")) { errors.Add($"port-lists.json \"{name}\": kind must be preset, server or probe"); continue; }
                lists.Add((name, kind, Str(l, "title") is { Length: > 0 } t ? t : name, Str(l, "hint"), spec));
            }
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            errors.Add($"port-lists.json: {ex.Message}");
        }
        return lists;
    }

    private static List<JsonElement> ReadLines(string file, string? text, List<string> errors)
    {
        var rows = new List<JsonElement>();
        int line = 0;
        foreach (var raw in (text ?? "").Split('\n'))
        {
            line++;
            if (raw.Trim().Length == 0) continue;
            try { rows.Add(JsonDocument.Parse(raw).RootElement.Clone()); }
            catch (JsonException ex) { errors.Add($"{file} line {line}: not valid JSON ({ex.Message})"); }
        }
        return rows;
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static bool SameName(string iana, string ours) =>
        string.Equals(Squash(iana), Squash(ours), StringComparison.OrdinalIgnoreCase);
    private static string Squash(string s) => new(s.Where(char.IsLetterOrDigit).ToArray());

    private static string Clean(string s) => string.Join(' ', s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static string Str(JsonElement o, string name) => StrOrNull(o, name) ?? "";
    private static string? StrOrNull(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v)
            ? v.ValueKind switch { JsonValueKind.String => v.GetString(), JsonValueKind.Number => v.GetRawText(), _ => null }
            : null;
    private static int Int(JsonElement o, string name, int fallback) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out int n) ? n : fallback;
    private static IEnumerable<string> Values(JsonElement o, string name)
    {
        if (o.ValueKind != JsonValueKind.Object || !o.TryGetProperty(name, out var v)) yield break;
        if (v.ValueKind == JsonValueKind.Array)
        {
            foreach (var e in v.EnumerateArray())
                if (e.ValueKind is JsonValueKind.String or JsonValueKind.Number)
                    yield return e.ValueKind == JsonValueKind.String ? e.GetString()! : e.GetRawText();
        }
        else if (v.ValueKind is JsonValueKind.String or JsonValueKind.Number)
            yield return v.ValueKind == JsonValueKind.String ? v.GetString()! : v.GetRawText();
    }

    internal static string ReadSchema()
    {
        using var s = typeof(ReferenceBuilder).Assembly.GetManifestResourceStream("DOrlos.Network.reference-schema.sql")
                      ?? throw new InvalidOperationException("The reference schema is missing.");
        return new StreamReader(s).ReadToEnd();
    }

    private static void Exec(SqliteConnection db, string sql)
    {
        using var c = db.CreateCommand();
        c.CommandText = sql;
        c.ExecuteNonQuery();
    }

    private static long Insert(SqliteConnection db, SqliteTransaction tx, string sql, params (string Name, object Value)[] args)
    {
        using var c = db.CreateCommand();
        c.Transaction = tx;
        c.CommandText = sql + "; SELECT last_insert_rowid();";
        foreach (var (n, v) in args) c.Parameters.AddWithValue(n, v ?? DBNull.Value);
        return (long)c.ExecuteScalar()!;
    }
}
