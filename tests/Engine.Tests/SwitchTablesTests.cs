namespace DOrlos.Network.Tests;

public class SwitchTablesTests
{
    // MACs as OID index digits
    private const string Printer = "0.17.34.51.68.85", Phone = "0.17.34.51.68.86", Laptop = "0.17.34.51.68.87";

    /// <summary>An access switch: printer on Gi1/0/3, phone and laptop on Gi1/0/5 (the laptop is plugged into the phone),
    /// and the uplink Gi1/0/48 toward the core, where the core switch announces itself over LLDP.</summary>
    private static readonly Dictionary<string, string> Access = new()
    {
        ["1.3.6.1.2.1.31.1.1.1.1.10003"] = "Gi1/0/3", ["1.3.6.1.2.1.31.1.1.1.1.10005"] = "Gi1/0/5", ["1.3.6.1.2.1.31.1.1.1.1.10048"] = "Gi1/0/48",
        ["1.3.6.1.2.1.17.1.4.1.2.3"] = "#10003", ["1.3.6.1.2.1.17.1.4.1.2.5"] = "#10005", ["1.3.6.1.2.1.17.1.4.1.2.48"] = "#10048",
        ["1.3.6.1.2.1.17.7.1.2.2.1.2.20." + Printer] = "#3", ["1.3.6.1.2.1.17.7.1.2.2.1.3.20." + Printer] = "#3",
        ["1.3.6.1.2.1.17.7.1.2.2.1.2.30." + Phone] = "#5", ["1.3.6.1.2.1.17.7.1.2.2.1.3.30." + Phone] = "#3",
        ["1.3.6.1.2.1.17.7.1.2.2.1.2.20." + Laptop] = "#5", ["1.3.6.1.2.1.17.7.1.2.2.1.3.20." + Laptop] = "#3",
        ["1.3.6.1.2.1.17.7.1.2.2.1.2.20.0.17.34.51.68.99"] = "#48", ["1.3.6.1.2.1.17.7.1.2.2.1.3.20.0.17.34.51.68.99"] = "#3",
        ["1.3.6.1.2.1.17.7.1.2.2.1.2.20.0.17.34.51.68.98"] = "#5", ["1.3.6.1.2.1.17.7.1.2.2.1.3.20.0.17.34.51.68.98"] = "#2", // not learned: ignored
        ["1.0.8802.1.1.2.1.4.1.1.9.0.48.1"] = "core-sw", ["1.0.8802.1.1.2.1.4.1.1.12.0.48.1"] = "x:2800",   // bridge + router
        ["1.0.8802.1.1.2.1.4.1.1.9.0.5.1"] = "SEP-phone", ["1.0.8802.1.1.2.1.4.1.1.12.0.5.1"] = "x:2400",  // bridge + telephone
    };

    [Fact]
    public Task Reads_learned_entries_names_vlans_and_neighbors() => FakeSnmpAgent.Run(Access, async (ip, port) =>
    {
        var t = await SwitchTables.ReadAsync(ip, SnmpCredential.V2c("public"), "access-sw", 2000, CancellationToken.None, port: port);
        Assert.NotNull(t);
        Assert.Equal(4, t.Entries.Count);                          // the not-learned entry is dropped
        var printer = t.Entries.Single(e => e.Mac == 0x001122334455);
        Assert.Equal("Gi1/0/3", printer.Port);
        Assert.Equal(20, printer.Vlan);
        Assert.Contains(10048, t.Uplinks);                         // core switch over LLDP
        Assert.DoesNotContain(10005, t.Uplinks);                   // a phone is an edge device, even though it bridges
    });

    [Fact]
    public Task Wifi_devices_sit_behind_their_access_point()
    {
        // An access point on Gi1/0/7 announcing bridge + WLAN access point, with two Wi-Fi devices learned on that port.
        var mib = new Dictionary<string, string>(Access)
        {
            ["1.3.6.1.2.1.31.1.1.1.1.10007"] = "Gi1/0/7", ["1.3.6.1.2.1.17.1.4.1.2.7"] = "#10007",
            ["1.3.6.1.2.1.17.7.1.2.2.1.2.40.0.17.34.51.68.112"] = "#7", ["1.3.6.1.2.1.17.7.1.2.2.1.3.40.0.17.34.51.68.112"] = "#3",
            ["1.3.6.1.2.1.17.7.1.2.2.1.2.40.0.17.34.51.68.113"] = "#7", ["1.3.6.1.2.1.17.7.1.2.2.1.3.40.0.17.34.51.68.113"] = "#3",
            ["1.0.8802.1.1.2.1.4.1.1.9.0.7.1"] = "lobby-ap", ["1.0.8802.1.1.2.1.4.1.1.12.0.7.1"] = "x:3000",  // bridge + WLAN access point
        };
        return FakeSnmpAgent.Run(mib, async (ip, port) =>
        {
            var t = (await SwitchTables.ReadAsync(ip, SnmpCredential.V2c("public"), "access-sw", 2000, CancellationToken.None, port: port))!;
            Assert.DoesNotContain(10007, t.Uplinks);
            var where = SwitchTables.Locate([t]);
            Assert.Equal("Gi1/0/7", where[0x001122334470].Port);
            Assert.Equal("lobby-ap", where[0x001122334470].Neighbor);
            Assert.Equal(2, where[0x001122334470].DevicesOnPort);
        });
    }

    [Fact]
    public Task Locates_devices_on_edge_ports_not_uplinks() => FakeSnmpAgent.Run(Access, async (ip, port) =>
    {
        var access = (await SwitchTables.ReadAsync(ip, SnmpCredential.V2c("public"), "access-sw", 2000, CancellationToken.None, port: port))!;
        // The core sees the printer behind its port toward the access switch, with many other devices.
        var core = new SwitchTable(2, "core-sw", [.. Enumerable.Range(0, 30).Select(i => new SwitchPortEntry(0x001122334455 + (ulong)i, 20, 1, "Te1/1/1"))], []);
        var where = SwitchTables.Locate([core, access]);
        Assert.Equal("access-sw", where[0x001122334455].SwitchName);
        Assert.Equal("Gi1/0/3", where[0x001122334455].Port);
        Assert.Equal(1, where[0x001122334455].DevicesOnPort);
        Assert.Equal("SEP-phone", where[0x001122334457].Neighbor);   // the laptop sits behind the phone
        Assert.False(where.ContainsKey(0x001122334499) && where[0x001122334499].SwitchName == "access-sw"); // uplink entry skipped
    });

    [Fact]
    public Task No_mac_table_means_not_a_switch() => FakeSnmpAgent.Run(new Dictionary<string, string> { ["1.3.6.1.2.1.1.5.0"] = "printer" }, async (ip, port) =>
        Assert.Null(await SwitchTables.ReadAsync(ip, SnmpCredential.V2c("public"), null, 1000, CancellationToken.None, port: port)));
}
