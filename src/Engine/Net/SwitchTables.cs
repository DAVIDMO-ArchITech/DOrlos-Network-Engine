namespace DOrlos.Network;

/// <summary>One MAC address a switch has learned on a port.</summary>
public sealed record SwitchPortEntry(ulong Mac, int? Vlan, int IfIndex, string Port);

/// <summary>A device a switch hears announcing itself (LLDP/CDP) on one of its ports.</summary>
public sealed record SwitchNeighbor(int IfIndex, string Port, string Name, string? Platform, bool IsInfrastructure, string Protocol);

/// <summary>What one switch knows: its learned MAC table and its LLDP/CDP neighbors.</summary>
public sealed record SwitchTable(uint Ip, string Name, IReadOnlyList<SwitchPortEntry> Entries, IReadOnlyList<SwitchNeighbor> Neighbors)
{
    /// <summary>Ports leading to other switches or routers: devices seen there are really plugged in further away.</summary>
    public HashSet<int> Uplinks { get; } = Neighbors.Where(n => n.IsInfrastructure).Select(n => n.IfIndex).ToHashSet();
    public Dictionary<int, int> MacsPerPort { get; } = Entries.GroupBy(e => e.IfIndex).ToDictionary(g => g.Key, g => g.Select(e => e.Mac).Distinct().Count());
}

/// <summary>Where a device is plugged in: the switch, its port and VLAN, and how many devices share that port.</summary>
public sealed record DeviceLocation(uint SwitchIp, string SwitchName, string Port, int? Vlan, int DevicesOnPort, string? Neighbor)
{
    public override string ToString() =>
        $"{SwitchName} port {Port}" + (Vlan is int v ? $", VLAN {v}" : "") + (DevicesOnPort > 1 ? $" ({DevicesOnPort} devices on this port{(Neighbor != null ? ", behind " + Neighbor : "")})" : "");
}

/// <summary>
/// Reads switches' MAC address tables over SNMP (read-only) to find which port every device is plugged into.
/// Follows the approach of Netdisco's macsuck: Q-BRIDGE-MIB first, BRIDGE-MIB next, Cisco's per-VLAN tables last;
/// bridge ports mapped to interfaces and names; only learned entries; uplinks found from LLDP/CDP neighbors; and a
/// device seen on several switches placed on the port with the fewest devices (its edge port).
/// </summary>
public static class SwitchTables
{
    private const string IfName = "1.3.6.1.2.1.31.1.1.1.1", IfDescr = "1.3.6.1.2.1.2.2.1.2",
        BasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2",
        QFdbPort = "1.3.6.1.2.1.17.7.1.2.2.1.2", QFdbStatus = "1.3.6.1.2.1.17.7.1.2.2.1.3",
        FdbPort = "1.3.6.1.2.1.17.4.3.1.2", FdbStatus = "1.3.6.1.2.1.17.4.3.1.3",
        CiscoVtpVlanState = "1.3.6.1.4.1.9.9.46.1.3.1.1.2",
        LldpRemSysName = "1.0.8802.1.1.2.1.4.1.1.9", LldpRemSysDesc = "1.0.8802.1.1.2.1.4.1.1.10", LldpRemCapsEnabled = "1.0.8802.1.1.2.1.4.1.1.12",
        CdpDeviceId = "1.3.6.1.4.1.9.9.23.1.2.1.1.6", CdpPlatform = "1.3.6.1.4.1.9.9.23.1.2.1.1.8", CdpCaps = "1.3.6.1.4.1.9.9.23.1.2.1.1.9";

    /// <summary>Reads one switch. Null when it has no MAC table (not a switch, or SNMP didn't allow it).</summary>
    public static async Task<SwitchTable?> ReadAsync(uint ip, SnmpCredential cred, string? name, int timeoutMs, CancellationToken ct, int? enterprise = null, int port = 161)
    {
        using var snmp = new SnmpClient(ip, cred, timeoutMs, port);
        var names = Index1(await snmp.WalkAsync(IfName, ct)).ToDictionary(kv => kv.Key, kv => kv.Value.AsText());
        if (names.Count == 0) foreach (var (k, v) in Index1(await snmp.WalkAsync(IfDescr, ct))) names[k] = v.AsText();
        var basePorts = Index1(await snmp.WalkAsync(BasePortIfIndex, ct)).ToDictionary(kv => kv.Key, kv => (int)kv.Value.AsLong());
        string PortName(int ifIndex) => names.TryGetValue(ifIndex, out var n) && n.Length > 0 ? n : $"#{ifIndex}";
        int IfIndexOf(int bridgePort, Dictionary<int, int> map) => map.TryGetValue(bridgePort, out var i) ? i : bridgePort;

        var entries = new List<SwitchPortEntry>();

        // Q-BRIDGE: index is fdbId.mac; the FDB ID is the VLAN on almost every switch.
        var qPorts = await snmp.WalkAsync(QFdbPort, ct);
        if (qPorts is { Count: > 0 })
        {
            var learned = Learned(await snmp.WalkAsync(QFdbStatus, ct), QFdbStatus);
            foreach (var v in qPorts)
            {
                var idx = v.Oid[(QFdbPort.Length + 1)..];
                if (learned != null && !learned.Contains(idx)) continue;
                var parts = idx.Split('.');
                if (parts.Length != 7 || (int)v.AsLong() == 0) continue;
                int ifIndex = IfIndexOf((int)v.AsLong(), basePorts);
                entries.Add(new(Mac(parts.AsSpan(1)), int.Parse(parts[0]), ifIndex, PortName(ifIndex)));
            }
        }

        // BRIDGE-MIB: one table, no VLAN.
        if (entries.Count == 0)
            entries.AddRange(await DotOneD(snmp, null, basePorts, PortName, ct));

        // Cisco keeps one bridge table per VLAN, read with "community@vlan" (v2c) or context "vlan-N" (v3).
        if (entries.Count == 0 && enterprise == 9)
        {
            var vlans = (await snmp.WalkAsync(CiscoVtpVlanState, ct) ?? [])
                .Select(v => int.Parse(v.Oid.Split('.')[^1])).Where(v => v is >= 1 and < 1002 or > 1005).Take(64).ToList();
            foreach (var vlan in vlans)
            {
                using var per = new SnmpClient(ip, cred.ForVlan(vlan), timeoutMs, port);
                var vlanBase = Index1(await per.WalkAsync(BasePortIfIndex, ct)).ToDictionary(kv => kv.Key, kv => (int)kv.Value.AsLong());
                entries.AddRange(await DotOneD(per, vlan, vlanBase, PortName, ct));
            }
        }
        if (entries.Count == 0) return null;

        var neighbors = new List<SwitchNeighbor>();
        // LLDP: index is timeMark.localPortNum.remIndex. The local port number is usually the bridge port.
        var lldpNames = await snmp.WalkAsync(LldpRemSysName, ct) ?? [];
        if (lldpNames.Count > 0)
        {
            var caps = (await snmp.WalkAsync(LldpRemCapsEnabled, ct) ?? []).ToDictionary(v => v.Oid[(LldpRemCapsEnabled.Length + 1)..], v => v.Raw);
            var descs = (await snmp.WalkAsync(LldpRemSysDesc, ct) ?? []).ToDictionary(v => v.Oid[(LldpRemSysDesc.Length + 1)..], v => v.AsText());
            foreach (var v in lldpNames)
            {
                var idx = v.Oid[(LldpRemSysName.Length + 1)..];
                var parts = idx.Split('.');
                if (parts.Length < 3) continue;
                int ifIndex = IfIndexOf(int.Parse(parts[1]), basePorts);
                // BITS, first octet MSB first: other, repeater, bridge, wlanAccessPoint, router, telephone, ...
                // A bridge or router leads to more of the network. Phones and access points bridge too, but they are where
                // devices end up (a PC behind a phone, Wi-Fi devices behind an access point), so they are edge devices.
                bool infra = caps.TryGetValue(idx, out var c) && c.Length > 0 && ((c[0] & 0x20) != 0 || (c[0] & 0x08) != 0) && (c[0] & 0x14) == 0;
                neighbors.Add(new(ifIndex, PortName(ifIndex), v.AsText(), descs.GetValueOrDefault(idx), infra, "LLDP"));
            }
        }
        // CDP (Cisco): index is ifIndex.deviceIndex.
        var cdpIds = await snmp.WalkAsync(CdpDeviceId, ct) ?? [];
        if (cdpIds.Count > 0)
        {
            var plats = (await snmp.WalkAsync(CdpPlatform, ct) ?? []).ToDictionary(v => v.Oid[(CdpPlatform.Length + 1)..], v => v.AsText());
            var caps = (await snmp.WalkAsync(CdpCaps, ct) ?? []).ToDictionary(v => v.Oid[(CdpCaps.Length + 1)..], v => v.Raw);
            foreach (var v in cdpIds)
            {
                var idx = v.Oid[(CdpDeviceId.Length + 1)..];
                int ifIndex = int.Parse(idx.Split('.')[0]);
                uint bits = caps.TryGetValue(idx, out var c) && c.Length == 4 ? (uint)(c[0] << 24 | c[1] << 16 | c[2] << 8 | c[3]) : 0;
                // router 0x01, bridges 0x02/0x04, switch 0x08; a phone (0x80) is an edge device even though it bridges a PC.
                bool infra = (bits & 0x0F) != 0 && (bits & 0x80) == 0;
                if (neighbors.Any(n => n.IfIndex == ifIndex && n.Name == v.AsText())) continue;
                neighbors.Add(new(ifIndex, PortName(ifIndex), v.AsText(), plats.GetValueOrDefault(idx), infra, "CDP"));
            }
        }
        return new SwitchTable(ip, name ?? IpUtil.ToText(ip), entries, neighbors);
    }

    private static async Task<List<SwitchPortEntry>> DotOneD(SnmpClient snmp, int? vlan, Dictionary<int, int> basePorts, Func<int, string> portName, CancellationToken ct)
    {
        var result = new List<SwitchPortEntry>();
        var ports = await snmp.WalkAsync(FdbPort, ct);
        if (ports is not { Count: > 0 }) return result;
        var learned = Learned(await snmp.WalkAsync(FdbStatus, ct), FdbStatus);
        foreach (var v in ports)
        {
            var idx = v.Oid[(FdbPort.Length + 1)..];
            if (learned != null && !learned.Contains(idx)) continue;
            var parts = idx.Split('.');
            if (parts.Length != 6 || (int)v.AsLong() == 0) continue;
            int ifIndex = basePorts.TryGetValue((int)v.AsLong(), out var i) ? i : (int)v.AsLong();
            result.Add(new(Mac(parts), vlan, ifIndex, portName(ifIndex)));
        }
        return result;
    }

    /// <summary>Indexes whose status is learned(3). Null when the device doesn't report status (then keep everything).</summary>
    private static HashSet<string>? Learned(List<SnmpValue>? status, string root) =>
        status is not { Count: > 0 } ? null : status.Where(s => s.AsLong() == 3).Select(s => s.Oid[(root.Length + 1)..]).ToHashSet();

    private static IEnumerable<KeyValuePair<int, SnmpValue>> Index1(List<SnmpValue>? values) =>
        (values ?? []).Select(v => new KeyValuePair<int, SnmpValue>(int.TryParse(v.Oid[(v.Oid.LastIndexOf('.') + 1)..], out var i) ? i : -1, v)).Where(kv => kv.Key >= 0);

    private static ulong Mac(ReadOnlySpan<string> six)
    {
        ulong m = 0;
        foreach (var p in six) m = m << 8 | byte.Parse(p);
        return m;
    }

    /// <summary>
    /// Places every MAC on its edge port: ports leading to other switches are skipped, and when a device is seen on
    /// several ports the one shared with the fewest devices wins. A port's LLDP/CDP neighbor (an access point or a
    /// phone) is named so the location reads "behind" it.
    /// </summary>
    public static Dictionary<ulong, DeviceLocation> Locate(IEnumerable<SwitchTable> tables)
    {
        var best = new Dictionary<ulong, DeviceLocation>();
        foreach (var t in tables)
        {
            var neighborOf = t.Neighbors.Where(n => !n.IsInfrastructure).GroupBy(n => n.IfIndex).ToDictionary(g => g.Key, g => g.First().Name);
            foreach (var e in t.Entries)
            {
                if (t.Uplinks.Contains(e.IfIndex)) continue;
                int count = t.MacsPerPort.GetValueOrDefault(e.IfIndex, 1);
                if (best.TryGetValue(e.Mac, out var have) && have.DevicesOnPort <= count) continue;
                best[e.Mac] = new DeviceLocation(t.Ip, t.Name, e.Port, e.Vlan, count, neighborOf.GetValueOrDefault(e.IfIndex));
            }
        }
        return best;
    }
}
