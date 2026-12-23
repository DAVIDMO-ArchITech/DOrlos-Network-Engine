namespace DOrlos.Network.Tests;

public class ArpWatchTests
{
    private const uint Gw = 0xC0A80101, Pc = 0xC0A80132; // 192.168.1.1, .50
    private static ArpSeen Reply(ulong mac, uint ip) => new(ArpKind.Reply, mac, ip, 0, 0);

    [Fact]
    public void SameMacTwice_NoAlert()
    {
        var w = new ArpWatch();
        Assert.Null(w.Observe(Reply(0x001122334455, Pc)));
        Assert.Null(w.Observe(Reply(0x001122334455, Pc)));
    }

    [Fact]
    public void SecondMac_RaisesConflictOnce()
    {
        var w = new ArpWatch();
        w.Observe(Reply(0x001122334455, Pc));
        var a = w.Observe(Reply(0x00AABBCCDDEE, Pc));
        Assert.NotNull(a);
        Assert.Equal(ArpAlertKind.Conflict, a!.Kind);
        Assert.Contains("00:AA:BB:CC:DD:EE", a.Text);
        Assert.Null(w.Observe(Reply(0x00AABBCCDDEE, Pc)));
    }

    [Fact]
    public void GatewayClaimedByOther_UsesKnownTable()
    {
        var w = new ArpWatch([Gw], new Dictionary<uint, ulong> { [Gw] = 0x00DEADBEEF01 });
        var a = w.Observe(Reply(0x00BADBADBAD0, Gw));
        Assert.Equal(ArpAlertKind.GatewayClaimed, a!.Kind);
        Assert.Equal(0x00DEADBEEF01UL, a.FirstMac);
    }

    [Fact]
    public void ProbesAndBroadcast_Ignored()
    {
        var w = new ArpWatch();
        Assert.Null(w.Observe(new ArpSeen(ArpKind.Probe, 0x001122334455, 0, 0, Pc)));
        Assert.Null(w.Observe(Reply(0xFFFFFFFFFFFF, Pc)));
        Assert.Empty(w.Owners);
    }
}
