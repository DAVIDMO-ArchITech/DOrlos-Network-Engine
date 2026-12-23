using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DOrlos.Network;

public sealed record NetBiosInfo(string? ComputerName, string? Workgroup, string? User, ulong? Mac, IReadOnlyList<string> Names);

/// <summary>NetBIOS node-status query (UDP 137): computer name, workgroup/domain, logged-on user and MAC from Windows PCs, Samba and many NAS boxes.</summary>
public static class NetBios
{
    public static byte[] BuildQuery(ushort id)
    {
        var p = new byte[50];
        BinaryPrimitives.WriteUInt16BigEndian(p, id);
        // flags 0, 1 question
        p[5] = 1;
        p[12] = 0x20;
        // "*" padded with NULs, first-level encoded: '*'=0x2A → "CK", 0x00 → "AA"
        p[13] = (byte)'C'; p[14] = (byte)'K';
        for (int i = 15; i < 45; i++) p[i] = (byte)'A';
        p[45] = 0;
        p[47] = 0x21; // NBSTAT
        p[49] = 0x01; // IN
        return p;
    }

    public static NetBiosInfo? Parse(ReadOnlySpan<byte> r)
    {
        if (r.Length < 57) return null;
        int pos = 12;
        while (pos < r.Length && r[pos] != 0)
        {
            if ((r[pos] & 0xC0) == 0xC0) { pos++; break; }
            pos += r[pos] + 1;
        }
        pos += 1 + 2 + 2 + 4 + 2; // end of name, type, class, TTL, RDLENGTH
        if (pos >= r.Length) return null;
        int count = r[pos++];
        string? computer = null, workgroup = null, user = null;
        var names = new List<string>();
        for (int i = 0; i < count && pos + 18 <= r.Length; i++, pos += 18)
        {
            string name = Encoding.ASCII.GetString(r.Slice(pos, 15)).TrimEnd(' ', '\0');
            byte suffix = r[pos + 15];
            bool group = (r[pos + 16] & 0x80) != 0;
            names.Add($"{name}<{suffix:X2}>{(group ? " group" : "")}");
            if (name.StartsWith("\u0001\u0002__MSBROWSE__")) continue;
            if (!group && suffix == 0x00 && computer == null) computer = name;
            else if (!group && suffix == 0x20 && computer == null) computer = name;
            else if (group && suffix == 0x00 && workgroup == null) workgroup = name;
            else if (!group && suffix == 0x03 && user == null) user = name;
        }
        if (user != null && computer != null && user.Equals(computer, StringComparison.OrdinalIgnoreCase)) user = null;
        ulong? mac = null;
        if (pos + 6 <= r.Length)
        {
            ulong m = MacAddress.FromBytes(r.Slice(pos, 6));
            if (MacAddress.IsUsable(m)) mac = m;
        }
        return computer == null && workgroup == null ? null : new NetBiosInfo(computer, workgroup, user, mac, names);
    }

    public static async Task<NetBiosInfo?> QueryAsync(uint ip, int timeoutMs, CancellationToken ct)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        var id = (ushort)Random.Shared.Next(1, 0xFFFF);
        var ep = new IPEndPoint(IpUtil.ToIp(ip), 137);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            await udp.SendAsync(BuildQuery(id), ep, cts.Token);
            while (true)
            {
                var res = await udp.ReceiveAsync(cts.Token);
                if (res.Buffer.Length >= 2 && BinaryPrimitives.ReadUInt16BigEndian(res.Buffer) == id) return Parse(res.Buffer);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }
}

/// <summary>Tiny DNS message writer/reader: enough for mDNS reverse lookups.</summary>
public static class DnsMessage
{
    public static byte[] Query(ushort id, string name, ushort type, bool unicastResponse)
    {
        var ms = new MemoryStream();
        Span<byte> h = stackalloc byte[12];
        h.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(h, id);
        h[5] = 1; // QDCOUNT
        ms.Write(h);
        WriteName(ms, name);
        Span<byte> q = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(q, type);
        BinaryPrimitives.WriteUInt16BigEndian(q[2..], (ushort)(unicastResponse ? 0x8001 : 0x0001));
        ms.Write(q);
        return ms.ToArray();
    }

    private static void WriteName(Stream s, string name)
    {
        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            var b = Encoding.UTF8.GetBytes(label);
            s.WriteByte((byte)b.Length);
            s.Write(b);
        }
        s.WriteByte(0);
    }

    public static string ReadName(ReadOnlySpan<byte> msg, ref int pos)
    {
        var sb = new StringBuilder();
        int jumps = 0, p = pos;
        bool jumped = false;
        while (p < msg.Length)
        {
            byte len = msg[p];
            if (len == 0) { p++; break; }
            if ((len & 0xC0) == 0xC0)
            {
                if (p + 1 >= msg.Length || ++jumps > 20) break;
                int target = ((len & 0x3F) << 8) | msg[p + 1];
                if (!jumped) pos = p + 2;
                jumped = true;
                p = target;
                continue;
            }
            p++;
            if (p + len > msg.Length) break;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.UTF8.GetString(msg.Slice(p, len)));
            p += len;
        }
        if (!jumped) pos = p;
        return sb.ToString();
    }

    /// <summary>Returns the first answer of the wanted type, decoded as a name (PTR) or text.</summary>
    public static string? FirstAnswerName(ReadOnlySpan<byte> msg, ushort wantedType)
    {
        if (msg.Length < 12) return null;
        int qd = BinaryPrimitives.ReadUInt16BigEndian(msg[4..]), an = BinaryPrimitives.ReadUInt16BigEndian(msg[6..]);
        int ns = BinaryPrimitives.ReadUInt16BigEndian(msg[8..]), ar = BinaryPrimitives.ReadUInt16BigEndian(msg[10..]);
        int pos = 12;
        for (int i = 0; i < qd; i++) { ReadName(msg, ref pos); pos += 4; }
        for (int i = 0; i < an + ns + ar && pos + 10 <= msg.Length; i++)
        {
            ReadName(msg, ref pos);
            if (pos + 10 > msg.Length) break;
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(msg[pos..]);
            int rdlen = BinaryPrimitives.ReadUInt16BigEndian(msg[(pos + 8)..]);
            int rdata = pos + 10;
            if (type == wantedType && rdata + rdlen <= msg.Length)
            {
                int p = rdata;
                return ReadName(msg, ref p);
            }
            pos = rdata + rdlen;
        }
        return null;
    }
}

/// <summary>
/// Multicast DNS (Bonjour/Avahi): asks the device itself for its ".local" name. Apple devices, Linux, Chromecasts,
/// printers, NAS boxes and most smart-home gear answer, even when they have no DNS record.
/// </summary>
public static class Mdns
{
    public static async Task<string?> ReverseLookupAsync(uint ip, int timeoutMs, CancellationToken ct)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        var id = (ushort)Random.Shared.Next(1, 0xFFFF);
        var query = DnsMessage.Query(id, IpUtil.ReverseName(ip), 12, unicastResponse: true);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            // A query from a non-5353 port is a "legacy unicast" query: the device replies straight back to us (RFC 6762 §6.7).
            await udp.SendAsync(query, new IPEndPoint(IpUtil.ToIp(ip), 5353), cts.Token);
            while (true)
            {
                var res = await udp.ReceiveAsync(cts.Token);
                var name = DnsMessage.FirstAnswerName(res.Buffer, 12);
                if (!string.IsNullOrWhiteSpace(name)) return name.TrimEnd('.');
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }
}
