using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace DOrlos.Network.Tests;

public class FramesTests
{
    private static readonly byte[] Me = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    private static readonly byte[] Bcast = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

    private static byte[] Eth(byte[] dst, byte[] src, ushort type, byte[] body, bool vlan = false)
    {
        var f = new List<byte>(dst.Concat(src));
        if (vlan) f.AddRange([0x81, 0x00, 0x00, 0x0A]);
        f.Add((byte)(type >> 8)); f.Add((byte)type);
        f.AddRange(body);
        return f.ToArray();
    }

    private static byte[] Arp(ushort op, byte[] sha, string spa, byte[] tha, string tpa) =>
        [0, 1, 8, 0, 6, 4, (byte)(op >> 8), (byte)op, .. sha, .. IPAddress.Parse(spa).GetAddressBytes(), .. tha, .. IPAddress.Parse(tpa).GetAddressBytes()];

    [Theory]
    [InlineData(1, "192.168.1.10", "192.168.1.1", ArpKind.Request)]
    [InlineData(2, "192.168.1.1", "192.168.1.10", ArpKind.Reply)]
    [InlineData(1, "0.0.0.0", "192.168.1.50", ArpKind.Probe)]
    [InlineData(1, "192.168.1.50", "192.168.1.50", ArpKind.Announcement)]
    [InlineData(2, "192.168.1.50", "192.168.1.50", ArpKind.Announcement)]
    public void Arp_kinds(int op, string spa, string tpa, ArpKind kind)
    {
        var a = Assert.IsType<ArpSeen>(Frames.Parse(Eth(Bcast, Me, 0x0806, Arp((ushort)op, Me, spa, new byte[6], tpa))));
        Assert.Equal(kind, a.Kind);
        Assert.Equal(0x001122334455UL, a.SenderMac);
        Assert.Equal(IpUtil.ToText(a.SenderIp), spa);
    }

    [Fact]
    public void Vlan_tagged_arp_is_read()
    {
        var a = Assert.IsType<ArpSeen>(Frames.Parse(Eth(Bcast, Me, 0x0806, Arp(1, Me, "10.0.0.5", new byte[6], "10.0.0.1"), vlan: true)));
        Assert.Equal("10.0.0.1", IpUtil.ToText(a.TargetIp));
        Assert.Equal([10], a.TagVlans);
    }

    [Fact]
    public void Tag_vlans_are_kept_outer_first()
    {
        // QinQ: outer S-tag VLAN 100 (priority 5 set, which must not leak into the ID), inner C-tag VLAN 40.
        byte[] f = [.. Bcast, .. Me, 0x88, 0xA8, 0xA0, 0x64, 0x81, 0x00, 0x00, 0x28, 0x08, 0x06, .. Arp(1, Me, "10.0.0.5", new byte[6], "10.0.0.1")];
        var a = Assert.IsType<ArpSeen>(Frames.Parse(f));
        Assert.Equal([100, 40], a.TagVlans);
        var untagged = Assert.IsType<ArpSeen>(Frames.Parse(Eth(Bcast, Me, 0x0806, Arp(1, Me, "10.0.0.5", new byte[6], "10.0.0.1"))));
        Assert.Empty(untagged.TagVlans);
    }

    [Fact]
    public void Other_frames_are_ignored()
    {
        Assert.Null(Frames.Parse(Eth(Bcast, Me, 0x0800, new byte[40])));   // IPv4
        Assert.Null(Frames.Parse(new byte[10]));
    }

    private static byte[] Tlv(int type, params byte[] v) => [(byte)(type << 1 | v.Length >> 8), (byte)v.Length, .. v];
    private static byte[] Str(string s) => Encoding.ASCII.GetBytes(s);

    [Fact]
    public void Lldp_from_a_switch()
    {
        byte[] body =
        [
            .. Tlv(1, [4, .. Me]),                               // chassis: MAC
            .. Tlv(2, [5, .. Str("Gi1/0/12")]),                  // port: interface name
            .. Tlv(3, 0, 120),                                   // TTL
            .. Tlv(4, Str("Office printer")),
            .. Tlv(5, Str("core-sw-01")),
            .. Tlv(6, Str("Cisco IOS Software, C9300")),
            .. Tlv(7, 0, 0x14, 0, 0x14),                          // bridge + router, enabled
            .. Tlv(8, [5, 1, 10, 0, 0, 2, 2, 0, 0, 0, 0, 0]),    // mgmt IPv4 10.0.0.2
            .. Tlv(127, [0x00, 0x80, 0xC2, 1, 0, 20]),           // port VLAN 20
            .. Tlv(127, [0x00, 0x12, 0xBB, 10, .. Str("C9300-48P")]),
            .. Tlv(0),
        ];
        var n = Assert.IsType<NeighborAnnouncement>(Frames.Parse(Eth([0x01, 0x80, 0xC2, 0, 0, 0x0E], Me, 0x88CC, body)));
        Assert.Equal("LLDP", n.Protocol);
        Assert.Equal("00:11:22:33:44:55", n.ChassisId);
        Assert.Equal("Gi1/0/12", n.PortId);
        Assert.Equal("core-sw-01", n.DeviceName);
        Assert.Equal("Office printer", n.PortDescription);
        Assert.Equal("C9300-48P", n.Platform);
        Assert.Equal(120, n.TtlSeconds);
        Assert.Equal(20, n.Vlan);
        Assert.Equal(["Bridge", "Router"], n.Capabilities);
        Assert.Equal(IPAddress.Parse("10.0.0.2"), Assert.Single(n.ManagementAddresses));
    }

    private static byte[] CdpTlv(int type, byte[] v) => [(byte)(type >> 8), (byte)type, (byte)((v.Length + 4) >> 8), (byte)(v.Length + 4), .. v];

    [Fact]
    public void Cdp_from_a_phone()
    {
        byte[] addr = [0, 0, 0, 1, 1, 1, 0xCC, 0, 4, 192, 168, 5, 20];
        byte[] cdp =
        [
            2, 180, 0, 0,
            .. CdpTlv(1, Str("SEP001122334455")),
            .. CdpTlv(2, addr),
            .. CdpTlv(3, Str("Port 1")),
            .. CdpTlv(4, [0, 0, 0, 0x90]),                       // host + phone
            .. CdpTlv(5, Str("sip88xx.14-2-1")),
            .. CdpTlv(6, Str("Cisco IP Phone 8845")),
            .. CdpTlv(0x0A, [0, 30]),
        ];
        byte[] llc = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00, .. cdp];
        var n = Assert.IsType<NeighborAnnouncement>(Frames.Parse(Eth([0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC], Me, (ushort)llc.Length, llc)));
        Assert.Equal("CDP", n.Protocol);
        Assert.Equal("SEP001122334455", n.DeviceName);
        Assert.Equal("Cisco IP Phone 8845", n.Platform);
        Assert.Equal("Cisco", n.Manufacturer);
        Assert.Equal("sip88xx.14-2-1", n.Software);
        Assert.Equal(30, n.Vlan);
        Assert.Equal(180, n.TtlSeconds);
        Assert.Equal(["Host", "Phone"], n.Capabilities);
        Assert.Equal(IPAddress.Parse("192.168.5.20"), Assert.Single(n.ManagementAddresses));
    }

    private static byte[] Block(uint type, byte[] body)
    {
        int pad = (4 - body.Length % 4) % 4, len = 12 + body.Length + pad;
        var b = new byte[len];
        BinaryPrimitives.WriteUInt32LittleEndian(b, type);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), (uint)len);
        body.CopyTo(b, 8);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(len - 4), (uint)len);
        return b;
    }

    [Fact]
    public void Pcapng_packets_are_read()
    {
        var frame = Eth(Bcast, Me, 0x0806, Arp(1, Me, "10.1.1.9", new byte[6], "10.1.1.1"));
        var epb = new byte[20 + frame.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(epb.AsSpan(12), (uint)frame.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(epb.AsSpan(16), (uint)frame.Length);
        frame.CopyTo(epb, 20);
        byte[] file =
        [
            .. Block(0x0A0D0D0A, [0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            .. Block(1, [1, 0, 0, 0, 0, 0, 0, 0]),
            .. Block(6, epb),
        ];
        var (link, data) = Assert.Single(Pcapng.Read(file));
        Assert.Equal(Pcapng.LinkEthernet, link);
        Assert.Equal(frame, data);
        Assert.Empty(Pcapng.Read(file[..20]));   // truncated: no crash
    }

    [Fact]
    public void Neighbor_table_reads_without_error()
    {
        var all = NeighborTable.Read();
        Assert.All(all, n => Assert.True(n.Mac is ulong m && MacAddress.IsUsable(m)));
    }
}
