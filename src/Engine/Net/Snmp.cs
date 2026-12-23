using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DOrlos.Network;

public sealed record SnmpInfo(string? Name, string? Description, string? Location, string? Contact, string? ObjectId);

/// <summary>
/// SNMP v2c GET of the "system" group (UDP 161). Managed switches, printers, UPS cards, NAS boxes and servers
/// usually answer with their model and firmware. Read-only: it never changes anything on the device.
/// </summary>
public static class Snmp
{
    public const string SysDescr = "1.3.6.1.2.1.1.1.0", SysObjectId = "1.3.6.1.2.1.1.2.0", SysContact = "1.3.6.1.2.1.1.4.0",
                        SysName = "1.3.6.1.2.1.1.5.0", SysLocation = "1.3.6.1.2.1.1.6.0";

    public static async Task<SnmpInfo?> GetSystemAsync(uint ip, string community, int timeoutMs, CancellationToken ct)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        int reqId = Random.Shared.Next(1, int.MaxValue);
        var packet = BuildGet(community, reqId, SysDescr, SysObjectId, SysContact, SysName, SysLocation);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            await udp.SendAsync(packet, new IPEndPoint(IpUtil.ToIp(ip), 161), cts.Token);
            var res = await udp.ReceiveAsync(cts.Token);
            var v = ParseResponse(res.Buffer);
            if (v == null || v.Count == 0) return null;
            v.TryGetValue(SysName, out var name); v.TryGetValue(SysDescr, out var descr);
            v.TryGetValue(SysLocation, out var loc); v.TryGetValue(SysContact, out var contact);
            v.TryGetValue(SysObjectId, out var oid);
            return new SnmpInfo(Blank(name), Blank(descr), Blank(loc), Blank(contact), Blank(oid));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }

    /// <summary>
    /// The system group, trying each credential in turn (the one that worked last time first, via
    /// <paramref name="preferred"/>). Returns the answer and the credential the device accepted.
    /// </summary>
    public static async Task<(SnmpInfo Info, SnmpCredential Credential)?> GetSystemAsync(uint ip, IReadOnlyList<SnmpCredential> credentials,
        int timeoutMs, CancellationToken ct, SnmpCredential? preferred = null)
    {
        // All at once: a device without SNMP costs one timeout, not one per credential. The preferred one wins ties,
        // then the order given.
        var order = (preferred != null && credentials.Contains(preferred) ? credentials.Where(c => c != preferred).Prepend(preferred) : credentials).ToList();
        var tries = order.Select(async cred =>
        {
            using var client = new SnmpClient(ip, cred, timeoutMs);
            var v = await client.GetAsync([SysDescr, SysObjectId, SysContact, SysName, SysLocation], ct);
            if (v is null || v.All(x => x.IsMissing)) return null;
            string? Get(string oid) => Blank(v.FirstOrDefault(x => x.Oid == oid).AsText());
            return new SnmpInfo(Get(SysName), Get(SysDescr), Get(SysLocation), Get(SysContact), Get(SysObjectId));
        }).ToList();
        var results = await Task.WhenAll(tries);
        for (int i = 0; i < order.Count; i++)
            if (results[i] is { } info) return (info, order[i]);
        return null;
    }

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    // ── BER encoding ──────────────────────────────────────────────────────────

    public static byte[] BuildGet(string community, int requestId, params string[] oids)
    {
        var varbinds = oids.Select(o => Tlv(0x30, [.. Oid(o), 0x05, 0x00])).SelectMany(b => b).ToArray();
        var pdu = Tlv(0xA0, [.. Int(requestId), .. Int(0), .. Int(0), .. Tlv(0x30, varbinds)]);
        return Tlv(0x30, [.. Int(1) /* v2c */, .. Tlv(0x04, Encoding.ASCII.GetBytes(community)), .. pdu]);
    }

    private static byte[] Tlv(byte tag, byte[] value)
    {
        var len = value.Length < 0x80 ? [(byte)value.Length]
                : value.Length < 0x100 ? [0x81, (byte)value.Length]
                : new byte[] { 0x82, (byte)(value.Length >> 8), (byte)value.Length };
        return [tag, .. len, .. value];
    }

    private static byte[] Int(int v)
    {
        var bytes = Enumerable.Reverse(BitConverter.GetBytes(v)).SkipWhile((b, i) => i < 3 && b == 0).ToList();
        if ((bytes[0] & 0x80) != 0) bytes.Insert(0, 0);
        return Tlv(0x02, bytes.ToArray());
    }

    private static byte[] Oid(string oid)
    {
        var parts = oid.Split('.').Select(uint.Parse).ToArray();
        var body = new List<byte> { (byte)(parts[0] * 40 + parts[1]) };
        foreach (var p in parts.Skip(2))
        {
            var stack = new Stack<byte>();
            uint x = p;
            stack.Push((byte)(x & 0x7F));
            while ((x >>= 7) > 0) stack.Push((byte)(0x80 | (x & 0x7F)));
            body.AddRange(stack);
        }
        return Tlv(0x06, body.ToArray());
    }

    public static string DecodeOid(ReadOnlySpan<byte> b)
    {
        if (b.Length == 0) return "";
        var sb = new StringBuilder($"{b[0] / 40}.{b[0] % 40}");
        ulong cur = 0;
        for (int i = 1; i < b.Length; i++)
        {
            cur = cur << 7 | (uint)(b[i] & 0x7F);
            if ((b[i] & 0x80) == 0) { sb.Append('.').Append(cur); cur = 0; }
        }
        return sb.ToString();
    }

    // ── BER decoding ──────────────────────────────────────────────────────────

    private static bool ReadTlv(ReadOnlySpan<byte> b, ref int pos, out byte tag, out int start, out int len)
    {
        tag = 0; start = 0; len = 0;
        if (pos + 2 > b.Length) return false;
        tag = b[pos++];
        int l = b[pos++];
        if ((l & 0x80) != 0)
        {
            int n = l & 0x7F;
            if (n is 0 or > 3 || pos + n > b.Length) return false;
            l = 0;
            for (int i = 0; i < n; i++) l = l << 8 | b[pos++];
        }
        if (pos + l > b.Length) return false;
        start = pos; len = l; pos += l;
        return true;
    }

    /// <summary>Parses a GetResponse into OID → value text. Returns null if it isn't a valid response.</summary>
    public static Dictionary<string, string>? ParseResponse(ReadOnlySpan<byte> b)
    {
        int pos = 0;
        if (!ReadTlv(b, ref pos, out var tag, out int s, out int l) || tag != 0x30) return null;
        var msg = b.Slice(s, l);
        int p = 0;
        if (!ReadTlv(msg, ref p, out tag, out _, out _) || tag != 0x02) return null;          // version
        if (!ReadTlv(msg, ref p, out tag, out _, out _) || tag != 0x04) return null;          // community
        if (!ReadTlv(msg, ref p, out tag, out s, out l) || tag != 0xA2) return null;          // GetResponse
        var pdu = msg.Slice(s, l);
        int q = 0;
        ReadTlv(pdu, ref q, out _, out _, out _);                                              // request id
        if (!ReadTlv(pdu, ref q, out _, out s, out l)) return null;                            // error status
        if (l == 1 && pdu[s] != 0) return null;
        ReadTlv(pdu, ref q, out _, out _, out _);                                              // error index
        if (!ReadTlv(pdu, ref q, out tag, out s, out l) || tag != 0x30) return null;
        var list = pdu.Slice(s, l);
        var result = new Dictionary<string, string>();
        int r = 0;
        while (r < list.Length)
        {
            if (!ReadTlv(list, ref r, out tag, out s, out l) || tag != 0x30) break;
            var vb = list.Slice(s, l);
            int v = 0;
            if (!ReadTlv(vb, ref v, out tag, out s, out l) || tag != 0x06) continue;
            var oid = DecodeOid(vb.Slice(s, l));
            if (!ReadTlv(vb, ref v, out tag, out s, out l)) continue;
            var val = vb.Slice(s, l);
            string? text = tag switch
            {
                0x04 => Printable(val),
                0x06 => DecodeOid(val),
                0x02 or 0x41 or 0x42 or 0x43 => val.ToArray().Aggregate(0L, (acc, x) => acc << 8 | x).ToString(),
                _ => null, // NULL / noSuchObject / noSuchInstance / endOfMibView
            };
            if (text != null) result[oid] = text;
        }
        return result;
    }

    private static string Printable(ReadOnlySpan<byte> v)
    {
        var s = Encoding.UTF8.GetString(v).Replace("\r", " ").Replace("\n", " ").Trim('\0', ' ');
        return s.Any(c => char.IsControl(c)) ? Convert.ToHexString(v) : s;
    }
}
