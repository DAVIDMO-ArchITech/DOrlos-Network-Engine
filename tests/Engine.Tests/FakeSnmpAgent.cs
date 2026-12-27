using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DOrlos.Network.Tests;

/// <summary>
/// A tiny SNMP v2c agent on loopback for tests: answers Get, GetNext and GetBulk from a dictionary for community
/// "public". Values: "#n" is an integer, "x:hex" raw octets, anything else a string.
/// <paramref name="dropFirst"/> ignores that many requests (a lost packet); <paramref name="staleFirst"/> sends a reply with
/// the wrong request ID before each real one (a late answer to an earlier request).
/// </summary>
internal static class FakeSnmpAgent
{
    public static async Task Run(IDictionary<string, string> mib, Func<uint, int, Task> test, int dropFirst = 0, bool staleFirst = false)
    {
        var sorted = new SortedDictionary<string, string>(mib, Comparer<string>.Create(SnmpClient.OidCompare));
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var cts = new CancellationTokenSource();
        var agent = Serve(udp, sorted, dropFirst, staleFirst, cts.Token);
        try { await test(IpUtil.ToUInt(IPAddress.Loopback), ((IPEndPoint)udp.Client.LocalEndPoint!).Port); }
        finally { cts.Cancel(); await agent; }
    }

    private static async Task Serve(UdpClient udp, SortedDictionary<string, string> mib, int dropFirst, bool staleFirst, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult r;
            try { r = await udp.ReceiveAsync(ct); } catch (OperationCanceledException) { return; }
            var m = new Ber.Reader(r.Buffer); m.Next(out _, out var msg);
            var x = new Ber.Reader(msg); x.Next(out _, out _); x.Next(out _, out var community); x.Next(out byte type, out var pdu);
            if (Encoding.ASCII.GetString(community.Span) != "public") continue;
            if (dropFirst-- > 0) continue;
            var p = new Ber.Reader(pdu); p.Next(out _, out var id); p.Next(out _, out _); p.Next(out _, out var reps); p.Next(out _, out var list);
            var oids = new List<string>();
            var l = new Ber.Reader(list);
            while (l.Next(out _, out var vb)) { var v = new Ber.Reader(vb); v.Next(out _, out var o); oids.Add(Snmp.DecodeOid(o.Span)); }
            var answer = new List<(string, byte[])>();
            foreach (var o in oids)
            {
                if (type == 0xA0) { answer.Add((o, mib.TryGetValue(o, out var s) ? Value(s) : [0x81, 0])); continue; }
                int n = type == 0xA5 ? (int)Ber.Long(reps) : 1;
                var next = mib.Keys.Where(k => SnmpClient.OidCompare(k, o) > 0).Take(n).ToList();
                foreach (var k in next) answer.Add((k, Value(mib[k])));
                if (next.Count < n) answer.Add((o, [0x82, 0]));
            }
            var vbs = answer.SelectMany(a => Ber.Seq([.. Ber.Oid(a.Item1), .. a.Item2])).ToArray();
            byte[] Reply(long reqId) => Ber.Seq([.. Ber.Int(1), .. Ber.Octets(Encoding.ASCII.GetBytes("public")),
                .. Ber.Tlv(0xA2, [.. Ber.Int(reqId), .. Ber.Int(0), .. Ber.Int(0), .. Ber.Seq(vbs)])]);
            if (staleFirst) await udp.SendAsync(Reply(Ber.Long(id) + 1000), r.RemoteEndPoint, ct);
            await udp.SendAsync(Reply(Ber.Long(id)), r.RemoteEndPoint, ct);
        }
    }

    private static byte[] Value(string s) =>
        s.StartsWith('#') ? Ber.Int(long.Parse(s[1..])) : s.StartsWith("x:") ? Ber.Octets(Convert.FromHexString(s[2..])) : Ber.Octets(Encoding.ASCII.GetBytes(s));
}
