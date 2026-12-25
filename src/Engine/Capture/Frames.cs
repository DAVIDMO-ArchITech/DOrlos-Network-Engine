using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace DOrlos.Network;

public enum ArpKind : byte
{
    /// <summary>"Who has this IP?"</summary>
    Request,
    /// <summary>"I have it, here's my MAC."</summary>
    Reply,
    /// <summary>A device checking an address is free before taking it (sender IP 0.0.0.0): it just joined.</summary>
    Probe,
    /// <summary>Gratuitous ARP: a device announcing its own IP (startup, IP change, failover).</summary>
    Announcement,
}

/// <summary>An ARP packet seen on the wire.</summary>
public sealed record ArpSeen(ArpKind Kind, ulong SenderMac, uint SenderIp, ulong TargetMac, uint TargetIp)
{
    /// <summary>VLAN IDs from the frame's 802.1Q / QinQ tags, outer tag first. Empty for an untagged frame.</summary>
    public IReadOnlyList<int> TagVlans { get; init; } = [];
}

/// <summary>
/// What a switch, phone, access point or router says about itself in an LLDP or CDP announcement: its name, model,
/// software, management address and the port the announcement left from.
/// </summary>
public sealed record NeighborAnnouncement(
    string Protocol, ulong SourceMac, string? ChassisId, string? DeviceName, string? PortId, string? PortDescription,
    string? Software, string? Platform, string? Manufacturer, string? Serial, IReadOnlyList<IPAddress> ManagementAddresses,
    IReadOnlyList<string> Capabilities, int? Vlan, int? TtlSeconds)
{
    /// <summary>VLAN IDs from the frame's own 802.1Q / QinQ tags, outer tag first (<see cref="Vlan"/> is the port VLAN the device announced). Empty for an untagged frame.</summary>
    public IReadOnlyList<int> TagVlans { get; init; } = [];
}

/// <summary>Turns raw Ethernet frames into ARP sightings and LLDP/CDP announcements. Everything else is ignored.</summary>
public static class Frames
{
    public const ushort EtherArp = 0x0806, EtherLldp = 0x88CC, EtherVlan = 0x8100, EtherQinQ = 0x88A8;
    public static readonly ulong CdpMulticast = 0x01000CCCCCCC;

    /// <summary>An <see cref="ArpSeen"/>, a <see cref="NeighborAnnouncement"/>, or null.</summary>
    public static object? Parse(ReadOnlySpan<byte> f)
    {
        if (f.Length < 14) return null;
        ulong dst = MacAddress.FromBytes(f[..6]), src = MacAddress.FromBytes(f[6..12]);
        int pos = 12;
        ushort type = BinaryPrimitives.ReadUInt16BigEndian(f[pos..]);
        List<int>? tags = null;
        while ((type == EtherVlan || type == EtherQinQ) && f.Length >= pos + 6)
        {
            // Tag control info: 3 bits priority, 1 bit drop-eligible, 12 bits VLAN ID.
            (tags ??= []).Add(BinaryPrimitives.ReadUInt16BigEndian(f[(pos + 2)..]) & 0x0FFF);
            pos += 4;
            type = BinaryPrimitives.ReadUInt16BigEndian(f[pos..]);
        }
        pos += 2;
        var body = f[pos..];
        IReadOnlyList<int> vlans = tags ?? (IReadOnlyList<int>)[];
        if (type == EtherArp) return ParseArp(body) is { } a ? a with { TagVlans = vlans } : null;
        if (type == EtherLldp) return ParseLldp(body, src) is { } l ? l with { TagVlans = vlans } : null;
        // 802.3 length field + LLC/SNAP: CDP is AA AA 03, OUI 00 00 0C, protocol 0x2000.
        if (type <= 1500 && dst == CdpMulticast && body.Length > 8 && body[0] == 0xAA && body[1] == 0xAA && body[2] == 0x03
            && body[3] == 0 && body[4] == 0 && body[5] == 0x0C && body[6] == 0x20 && body[7] == 0x00)
            return ParseCdp(body[8..], src) is { } c ? c with { TagVlans = vlans } : null;
        return null;
    }

    public static ArpSeen? ParseArp(ReadOnlySpan<byte> a)
    {
        // Ethernet/IPv4 only: htype 1, ptype 0x0800, hlen 6, plen 4.
        if (a.Length < 28 || BinaryPrimitives.ReadUInt16BigEndian(a) != 1 || BinaryPrimitives.ReadUInt16BigEndian(a[2..]) != 0x0800
            || a[4] != 6 || a[5] != 4) return null;
        ushort op = BinaryPrimitives.ReadUInt16BigEndian(a[6..]);
        ulong sha = MacAddress.FromBytes(a[8..14]), tha = MacAddress.FromBytes(a[18..24]);
        uint spa = BinaryPrimitives.ReadUInt32BigEndian(a[14..]), tpa = BinaryPrimitives.ReadUInt32BigEndian(a[24..]);
        ArpKind kind = op switch
        {
            1 when spa == 0 => ArpKind.Probe,
            1 when spa == tpa => ArpKind.Announcement,
            1 => ArpKind.Request,
            2 when spa == tpa => ArpKind.Announcement,
            2 => ArpKind.Reply,
            _ => (ArpKind)255,
        };
        return (byte)kind == 255 ? null : new ArpSeen(kind, sha, spa, tha, tpa);
    }

    private static readonly string[] LldpCaps = ["Other", "Repeater", "Bridge", "Access point", "Router", "Phone", "Cable device", "Station", "C-VLAN", "S-VLAN", "Two-port MAC relay"];

    public static NeighborAnnouncement? ParseLldp(ReadOnlySpan<byte> b, ulong src)
    {
        string? chassis = null, port = null, portDesc = null, name = null, desc = null, model = null, maker = null, serial = null, sw = null;
        int? ttl = null, vlan = null;
        var mgmt = new List<IPAddress>();
        var caps = new List<string>();
        int pos = 0;
        while (pos + 2 <= b.Length)
        {
            ushort hdr = BinaryPrimitives.ReadUInt16BigEndian(b[pos..]);
            int type = hdr >> 9, len = hdr & 0x1FF;
            pos += 2;
            if (type == 0 || pos + len > b.Length) break;
            var v = b.Slice(pos, len);
            pos += len;
            switch (type)
            {
                case 1: chassis = IdValue(v, macSubtype: 4); break;
                case 2: port = IdValue(v, macSubtype: 3); break;
                case 3 when len >= 2: ttl = BinaryPrimitives.ReadUInt16BigEndian(v); break;
                case 4: portDesc = Text(v); break;
                case 5: name = Text(v); break;
                case 6: desc = Text(v); break;
                case 7 when len >= 4:
                    ushort enabled = BinaryPrimitives.ReadUInt16BigEndian(v[2..]);
                    for (int i = 0; i < LldpCaps.Length; i++) if ((enabled & (1 << i)) != 0) caps.Add(LldpCaps[i]);
                    break;
                case 8 when len >= 2:
                    int alen = v[0]; // length of subtype + address
                    if (alen >= 5 && v[1] == 1 && v.Length >= 6) mgmt.Add(new IPAddress(v.Slice(2, 4)));
                    else if (alen >= 17 && v[1] == 2 && v.Length >= 18) mgmt.Add(new IPAddress(v.Slice(2, 16)));
                    break;
                case 127 when len >= 4:
                    uint oui = (uint)(v[0] << 16 | v[1] << 8 | v[2]);
                    int sub = v[3];
                    var val = v[4..];
                    if (oui == 0x0080C2 && sub == 1 && val.Length >= 2) vlan = BinaryPrimitives.ReadUInt16BigEndian(val);   // 802.1 port VLAN
                    else if (oui == 0x0012BB)                                                                               // LLDP-MED inventory
                    {
                        if (sub == 7) sw = Text(val);
                        else if (sub == 8) serial = Text(val);
                        else if (sub == 9) maker = Text(val);
                        else if (sub == 10) model = Text(val);
                    }
                    break;
            }
        }
        if (chassis is null && name is null) return null;
        return new NeighborAnnouncement("LLDP", src, chassis, name, port, portDesc, sw ?? desc, model, maker, serial, mgmt, caps, vlan, ttl);
    }

    private static readonly string[] CdpCaps = ["Router", "Bridge", "Source-route bridge", "Switch", "Host", "IGMP", "Repeater", "Phone", "Remote", "CVTA", "Two-port MAC relay"];

    public static NeighborAnnouncement? ParseCdp(ReadOnlySpan<byte> b, ulong src)
    {
        if (b.Length < 4) return null;
        int ttl = b[1];
        string? id = null, port = null, sw = null, platform = null;
        int? vlan = null;
        var mgmt = new List<IPAddress>();
        var caps = new List<string>();
        int pos = 4;
        while (pos + 4 <= b.Length)
        {
            int type = BinaryPrimitives.ReadUInt16BigEndian(b[pos..]), len = BinaryPrimitives.ReadUInt16BigEndian(b[(pos + 2)..]);
            if (len < 4 || pos + len > b.Length) break;
            var v = b.Slice(pos + 4, len - 4);
            pos += len;
            switch (type)
            {
                case 0x01: id = Text(v); break;
                case 0x02: case 0x16: CdpAddresses(v, mgmt); break;
                case 0x03: port = Text(v); break;
                case 0x04 when v.Length >= 4:
                    uint c = BinaryPrimitives.ReadUInt32BigEndian(v);
                    for (int i = 0; i < CdpCaps.Length; i++) if ((c & (1u << i)) != 0) caps.Add(CdpCaps[i]);
                    break;
                case 0x05: sw = Text(v); break;
                case 0x06: platform = Text(v); break;
                case 0x0A when v.Length >= 2: vlan = BinaryPrimitives.ReadUInt16BigEndian(v); break;
            }
        }
        if (id is null) return null;
        return new NeighborAnnouncement("CDP", src, id, id, port, null, sw, platform, platform != null && platform.StartsWith("cisco", StringComparison.OrdinalIgnoreCase) ? "Cisco" : null,
            null, mgmt.Distinct().ToList(), caps, vlan, ttl);
    }

    private static void CdpAddresses(ReadOnlySpan<byte> v, List<IPAddress> into)
    {
        if (v.Length < 4) return;
        int n = (int)BinaryPrimitives.ReadUInt32BigEndian(v), p = 4;
        for (int i = 0; i < n && p + 2 <= v.Length; i++)
        {
            int plen = v[p + 1];
            if (p + 2 + plen + 2 > v.Length) return;
            var proto = v.Slice(p + 2, plen);
            int alen = BinaryPrimitives.ReadUInt16BigEndian(v[(p + 2 + plen)..]);
            int a = p + 4 + plen;
            if (a + alen > v.Length) return;
            if (plen == 1 && proto[0] == 0xCC && alen == 4) into.Add(new IPAddress(v.Slice(a, 4)));
            else if (alen == 16) into.Add(new IPAddress(v.Slice(a, 16)));
            p = a + alen;
        }
    }

    /// <summary>LLDP chassis/port ID: a MAC for the MAC subtype, a network address for subtype 5 (chassis), else text.</summary>
    private static string? IdValue(ReadOnlySpan<byte> v, int macSubtype)
    {
        if (v.Length < 2) return null;
        var data = v[1..];
        if (v[0] == macSubtype && data.Length == 6) return MacAddress.Format(MacAddress.FromBytes(data));
        if (macSubtype == 4 && v[0] == 5 && data.Length == 5 && data[0] == 1) return new IPAddress(data[1..]).ToString();
        return Text(data);
    }

    private static string? Text(ReadOnlySpan<byte> v)
    {
        var s = Encoding.UTF8.GetString(v).Trim('\0', ' ', '\r', '\n');
        if (s.Length == 0) return null;
        return s.Any(char.IsControl) ? string.Concat(s.Select(ch => char.IsControl(ch) ? ' ' : ch)).Trim() : s;
    }
}

/// <summary>Reads the packets out of a pcapng file (what <c>pktmon etl2pcap</c> writes).</summary>
public static class Pcapng
{
    public const ushort LinkEthernet = 1;

    /// <summary>Every captured packet as (link type, bytes). Stops quietly at a truncated or damaged block.</summary>
    public static IEnumerable<(ushort LinkType, byte[] Data)> Read(byte[] file)
    {
        var links = new List<ushort>();
        int pos = 0;
        while (pos + 12 <= file.Length)
        {
            uint type = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(pos));
            int len = (int)BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan(pos + 4));
            if (len < 12 || pos + len > file.Length) yield break;
            var body = file.AsMemory(pos + 8, len - 12);
            switch (type)
            {
                case 0x0A0D0D0A:   // section header: a new section restarts interface numbering
                    if (body.Length >= 4 && BinaryPrimitives.ReadUInt32LittleEndian(body.Span) != 0x1A2B3C4D) yield break; // big-endian: not written by pktmon
                    links.Clear();
                    break;
                case 1 when body.Length >= 8:   // interface description
                    links.Add(BinaryPrimitives.ReadUInt16LittleEndian(body.Span));
                    break;
                case 6 when body.Length >= 20:  // enhanced packet
                {
                    int iface = (int)BinaryPrimitives.ReadUInt32LittleEndian(body.Span);
                    int cap = (int)BinaryPrimitives.ReadUInt32LittleEndian(body.Span[12..]);
                    if (cap >= 0 && 20 + cap <= body.Length)
                        yield return (iface < links.Count ? links[iface] : LinkEthernet, body.Slice(20, cap).ToArray());
                    break;
                }
                case 3 when body.Length >= 4:   // simple packet
                {
                    int orig = (int)BinaryPrimitives.ReadUInt32LittleEndian(body.Span);
                    int cap = Math.Min(orig, body.Length - 4);
                    yield return (links.Count > 0 ? links[0] : LinkEthernet, body.Slice(4, cap).ToArray());
                    break;
                }
            }
            pos += len;
        }
    }
}
