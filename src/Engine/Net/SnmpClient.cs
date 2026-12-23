using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace DOrlos.Network;

public enum SnmpVersion : byte { V1 = 0, V2c = 1, V3 = 3 }
public enum SnmpAuth : byte { None, Md5, Sha1, Sha256 }
public enum SnmpPriv : byte { None, Des, Aes128 }

/// <summary>
/// How to talk SNMP to a device: a community for v1/v2c, or a user with optional authentication and encryption for v3.
/// Everything this engine sends is read-only (Get, GetNext, GetBulk).
/// </summary>
public sealed record SnmpCredential(SnmpVersion Version, string Community = "public", string User = "", SnmpAuth Auth = SnmpAuth.None,
    string AuthPassword = "", SnmpPriv Priv = SnmpPriv.None, string PrivPassword = "", string Context = "")
{
    public static SnmpCredential V2c(string community) => new(SnmpVersion.V2c, community);
    public static SnmpCredential V3(string user, SnmpAuth auth = SnmpAuth.None, string authPassword = "", SnmpPriv priv = SnmpPriv.None, string privPassword = "") =>
        new(SnmpVersion.V3, "", user, auth, authPassword, priv, privPassword);

    /// <summary>A label safe to show: never includes a password or the community text.</summary>
    public string Describe() => Version switch
    {
        SnmpVersion.V3 => $"v3 user “{User}” ({(Auth == SnmpAuth.None ? "no auth" : Auth.ToString().ToUpperInvariant())}{(Priv == SnmpPriv.None ? "" : " + " + Priv.ToString().ToUpperInvariant())})",
        SnmpVersion.V1 => "v1 community",
        _ => "v2c community",
    };

    public override string ToString() => Describe();

    /// <summary>
    /// The same credential for one VLAN's view of a switch (Cisco keeps a MAC table per VLAN): "community@vlan" on
    /// v1/v2c, context "vlan-N" on v3.
    /// </summary>
    public SnmpCredential ForVlan(int vlan) => Version == SnmpVersion.V3 ? this with { Context = $"vlan-{vlan}" } : this with { Community = $"{Community}@{vlan}" };
}

/// <summary>One value from an SNMP response.</summary>
public readonly record struct SnmpValue(string Oid, byte Tag, byte[] Raw)
{
    public const byte TagInteger = 0x02, TagOctets = 0x04, TagNull = 0x05, TagOid = 0x06, TagIp = 0x40, TagCounter = 0x41, TagGauge = 0x42,
                      TagTicks = 0x43, TagCounter64 = 0x46, TagNoSuchObject = 0x80, TagNoSuchInstance = 0x81, TagEndOfMib = 0x82;

    public bool IsMissing => Tag is TagNull or TagNoSuchObject or TagNoSuchInstance or TagEndOfMib;

    public long AsLong()
    {
        if (Raw.Length == 0) return 0;
        long v = Tag == TagInteger && (Raw[0] & 0x80) != 0 ? -1 : 0;
        foreach (var b in Raw) v = v << 8 | b;
        return v;
    }

    /// <summary>Text for strings, dotted text for OIDs and IP addresses, digits for numbers.</summary>
    public string AsText() => Tag switch
    {
        TagOctets => Printable(Raw),
        TagOid => Snmp.DecodeOid(Raw),
        TagIp when Raw.Length == 4 => new IPAddress(Raw).ToString(),
        TagInteger or TagCounter or TagGauge or TagTicks or TagCounter64 => AsLong().ToString(),
        _ => "",
    };

    private static string Printable(byte[] v)
    {
        var s = Encoding.UTF8.GetString(v).Replace("\r", " ").Replace("\n", " ").Trim('\0', ' ');
        return s.Any(char.IsControl) ? Convert.ToHexString(v) : s;
    }
}

/// <summary>
/// A read-only SNMP client for v1, v2c and v3 (USM: MD5, SHA-1 or SHA-256 authentication; DES or AES-128 privacy).
/// Get reads named values; Walk reads a whole table (GetBulk on v2c/v3, GetNext on v1).
/// </summary>
public sealed class SnmpClient : IDisposable
{
    private readonly UdpClient _udp = new(AddressFamily.InterNetwork);
    private readonly IPEndPoint _target;
    private readonly SnmpCredential _cred;
    private readonly int _timeoutMs;
    private int _requestId = Random.Shared.Next(1, int.MaxValue / 2);

    // v3 state, learned from the device's discovery report
    private byte[] _engineId = [];
    private int _boots, _time;
    private DateTime _timeAt;
    private byte[]? _authKey, _privKey;
    private long _salt = Random.Shared.NextInt64();

    public SnmpClient(uint ip, SnmpCredential cred, int timeoutMs = 1500, int port = 161)
    {
        _target = new IPEndPoint(IpUtil.ToIp(ip), port);
        _cred = cred;
        _timeoutMs = timeoutMs;
    }

    public void Dispose() => _udp.Dispose();

    /// <summary>Reads the given OIDs. Null when the device didn't answer (or refused the credential).</summary>
    public async Task<List<SnmpValue>?> GetAsync(IReadOnlyList<string> oids, CancellationToken ct)
        => await RequestAsync(0xA0, oids, 0, 0, ct);

    /// <summary>
    /// Reads every value under <paramref name="root"/> in order. Stops after <paramref name="max"/> values.
    /// Returns what it got so far if the device stops answering part-way; null if it never answered.
    /// </summary>
    public async Task<List<SnmpValue>?> WalkAsync(string root, CancellationToken ct, int max = 50_000)
    {
        // Like net-snmp's snmpwalk and Netdisco: GetBulk in batches; when a device chokes (tooBig, or silence on a
        // big batch) shrink the batch and retry; agents without GetBulk fall back to GetNext. Stop at the end of the
        // subtree, at endOfMibView, or when a device stops moving forward (some loop back on themselves).
        var result = new List<SnmpValue>();
        string prefix = root + ".", next = root;
        bool any = false, bulk = _cred.Version != SnmpVersion.V1;
        int reps = 20, failures = 0;
        while (result.Count < max)
        {
            var batch = bulk ? await RequestAsync(0xA5, [next], 0, reps, ct) : await RequestAsync(0xA1, [next], 0, 0, ct);
            if (batch is null)
            {
                if (bulk && reps > 5) { reps = Math.Max(5, reps / 3); continue; }
                if (bulk && !any) { bulk = false; continue; }
                if (++failures <= 1) continue;  // one more try for a lost packet
                return any ? result : null;
            }
            failures = 0;
            any = true;
            bool done = batch.Count == 0;
            foreach (var v in batch)
            {
                if (v.IsMissing || !v.Oid.StartsWith(prefix, StringComparison.Ordinal) || OidCompare(v.Oid, next) <= 0) { done = true; break; }
                result.Add(v);
                next = v.Oid;
            }
            if (done) break;
        }
        return result;
    }

    /// <summary>Orders dotted OIDs numerically (so a walk can tell a device looping back on itself).</summary>
    public static int OidCompare(string a, string b)
    {
        var x = a.Split('.'); var y = b.Split('.');
        for (int i = 0; i < Math.Min(x.Length, y.Length); i++)
        {
            int c = ulong.Parse(x[i]).CompareTo(ulong.Parse(y[i]));
            if (c != 0) return c;
        }
        return x.Length.CompareTo(y.Length);
    }

    private async Task<List<SnmpValue>?> RequestAsync(byte pduType, IReadOnlyList<string> oids, int nonRepeaters, int maxReps, CancellationToken ct)
    {
        if (_cred.Version == SnmpVersion.V3 && _engineId.Length == 0 && !await DiscoverAsync(ct)) return null;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            int id = Interlocked.Increment(ref _requestId);
            var pdu = Pdu(pduType, id, nonRepeaters, maxReps, oids);
            var msg = _cred.Version == SnmpVersion.V3 ? V3Message(pdu, id, reportable: true) : Ber.Seq([.. Ber.Int((int)_cred.Version), .. Ber.Octets(Encoding.ASCII.GetBytes(_cred.Community)), .. pdu]);
            var reply = await SendAsync(msg, ct);
            if (reply is null) return null;
            var parsed = Parse(reply, id, out bool timeWindow);
            if (parsed != null) return parsed;
            // A v3 "not in time window" report carries the device's clock: resync once and retry.
            if (!timeWindow) return null;
        }
        return null;
    }

    private async Task<byte[]?> SendAsync(byte[] msg, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_timeoutMs);
        try
        {
            await _udp.SendAsync(msg, _target, cts.Token);
            while (true)
            {
                var r = await _udp.ReceiveAsync(cts.Token);
                if (r.RemoteEndPoint.Address.Equals(_target.Address)) return r.Buffer;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }

    private static byte[] Pdu(byte type, int id, int a, int b, IReadOnlyList<string> oids)
    {
        var vbs = oids.SelectMany(o => Ber.Seq([.. Ber.Oid(o), 0x05, 0x00])).ToArray();
        return Ber.Tlv(type, [.. Ber.Int(id), .. Ber.Int(a), .. Ber.Int(b), .. Ber.Seq(vbs)]);
    }

    // ── v3 (RFC 3414 USM, RFC 3826 AES, RFC 7860 SHA-2) ─────────────────────

    private async Task<bool> DiscoverAsync(CancellationToken ct)
    {
        int id = Interlocked.Increment(ref _requestId);
        var probe = V3Message(Pdu(0xA0, id, 0, 0, []), id, reportable: true, discovery: true);
        var reply = await SendAsync(probe, ct);
        if (reply is null) return false;
        Parse(reply, id, out _, discovery: true);
        if (_engineId.Length == 0) return false;
        if (_cred.Auth != SnmpAuth.None)
        {
            _authKey = Localize(PasswordToKey(_cred.AuthPassword, _cred.Auth), _engineId, _cred.Auth);
            if (_cred.Priv != SnmpPriv.None)
                _privKey = Localize(PasswordToKey(_cred.PrivPassword, _cred.Auth), _engineId, _cred.Auth);
        }
        return true;
    }

    private int AuthLength => _cred.Auth switch { SnmpAuth.Sha256 => 24, SnmpAuth.None => 0, _ => 12 };

    private byte[] V3Message(byte[] pdu, int msgId, bool reportable, bool discovery = false)
    {
        bool auth = !discovery && _cred.Auth != SnmpAuth.None, priv = auth && _cred.Priv != SnmpPriv.None;
        byte flags = (byte)((auth ? 1 : 0) | (priv ? 2 : 0) | (reportable ? 4 : 0));
        int time = discovery ? 0 : _time + (int)(DateTime.UtcNow - _timeAt).TotalSeconds;
        int boots = discovery ? 0 : _boots;

        var scoped = Ber.Seq([.. Ber.Octets(discovery ? [] : _engineId), .. Ber.Octets(discovery ? [] : Encoding.UTF8.GetBytes(_cred.Context)), .. pdu]);
        byte[] privParams = [];
        byte[] scopedField = scoped;
        if (priv)
        {
            long salt = Interlocked.Increment(ref _salt);
            (scopedField, privParams) = Encrypt(scoped, boots, time, salt);
            scopedField = Ber.Octets(scopedField);
        }
        byte[] Sec(byte[] authParams) => Ber.Octets(Ber.Seq([
            .. Ber.Octets(discovery ? [] : _engineId), .. Ber.Int(boots), .. Ber.Int(time),
            .. Ber.Octets(discovery ? [] : Encoding.UTF8.GetBytes(_cred.User)), .. Ber.Octets(authParams), .. Ber.Octets(privParams)]));
        byte[] Whole(byte[] authParams) => Ber.Seq([
            .. Ber.Int(3), .. Ber.Seq([.. Ber.Int(msgId), .. Ber.Int(65507), .. Ber.Octets([flags]), .. Ber.Int(3)]),
            .. Sec(authParams), .. scopedField]);

        if (!auth) return Whole([]);
        var placeholder = new byte[AuthLength];
        var msg = Whole(placeholder);
        var mac = Hmac(msg)[..AuthLength];
        int at = IndexOf(msg, placeholder, Sec([]).Length); // the zeroed auth field
        mac.CopyTo(msg, at);
        return msg;
    }

    private static int IndexOf(byte[] msg, byte[] zeros, int from)
    {
        // The auth parameters are the only run of AuthLength zero bytes preceded by their OCTET STRING header.
        for (int i = 2; i + zeros.Length <= msg.Length; i++)
            if (msg[i - 2] == 0x04 && msg[i - 1] == zeros.Length && msg.AsSpan(i, zeros.Length).SequenceEqual(zeros)) return i;
        throw new InvalidOperationException("auth field not found");
    }

    private byte[] Hmac(byte[] data) => _cred.Auth switch
    {
        SnmpAuth.Md5 => HMACMD5.HashData(_authKey!, data),
        SnmpAuth.Sha1 => HMACSHA1.HashData(_authKey!, data),
        _ => HMACSHA256.HashData(_authKey!, data),
    };

    /// <summary>RFC 3414 password-to-key: hash 1 MB of the repeated password.</summary>
    public static byte[] PasswordToKey(string password, SnmpAuth auth)
    {
        lock (KeyCache)
            if (KeyCache.TryGetValue((password, auth), out var cached)) return cached;
        var key = PasswordToKeyUncached(password, auth);
        lock (KeyCache) KeyCache[(password, auth)] = key;
        return key;
    }

    private static readonly Dictionary<(string, SnmpAuth), byte[]> KeyCache = [];

    private static byte[] PasswordToKeyUncached(string password, SnmpAuth auth)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        if (pw.Length == 0) return [];
        using var h = Algo(auth);
        var buf = new byte[1_048_576];
        for (int i = 0; i < buf.Length; i++) buf[i] = pw[i % pw.Length];
        return h.ComputeHash(buf);
    }

    /// <summary>RFC 3414 key localization: hash(key + engineID + key).</summary>
    public static byte[] Localize(byte[] key, byte[] engineId, SnmpAuth auth)
    {
        using var h = Algo(auth);
        return h.ComputeHash([.. key, .. engineId, .. key]);
    }

    private static HashAlgorithm Algo(SnmpAuth a) => a switch { SnmpAuth.Md5 => MD5.Create(), SnmpAuth.Sha1 => SHA1.Create(), _ => SHA256.Create() };

    private (byte[] Cipher, byte[] PrivParams) Encrypt(byte[] plain, int boots, int time, long salt)
    {
        var key = _privKey!;
        if (_cred.Priv == SnmpPriv.Aes128)
        {
            var saltBytes = new byte[8]; BinaryPrimitives.WriteInt64BigEndian(saltBytes, salt);
            using var aes = Aes.Create(); aes.Key = key[..16];
            return (AesCfb(aes, AesIv(boots, time, saltBytes), plain, encrypt: true), saltBytes);
        }
        var desSalt = new byte[8];
        BinaryPrimitives.WriteInt32BigEndian(desSalt, boots);
        BinaryPrimitives.WriteInt32BigEndian(desSalt.AsSpan(4), (int)salt);
        var iv = new byte[8];
        for (int i = 0; i < 8; i++) iv[i] = (byte)(key[8 + i] ^ desSalt[i]);
        int padded = (plain.Length + 7) / 8 * 8;
        var input = new byte[padded]; plain.CopyTo(input, 0);
#pragma warning disable SYSLIB0021 // DES is what SNMPv3 "DES" privacy is; older devices only offer it.
        using var des = DES.Create(); des.Key = key[..8];
#pragma warning restore SYSLIB0021
        return (des.EncryptCbc(input, iv, PaddingMode.None), desSalt);
    }

    private byte[]? Decrypt(byte[] cipher, byte[] privParams, int boots, int time)
    {
        var key = _privKey!;
        try
        {
            if (_cred.Priv == SnmpPriv.Aes128)
            {
                using var aes = Aes.Create(); aes.Key = key[..16];
                return AesCfb(aes, AesIv(boots, time, privParams), cipher, encrypt: false);
            }
            if (cipher.Length % 8 != 0 || privParams.Length != 8) return null;
            var iv = new byte[8];
            for (int i = 0; i < 8; i++) iv[i] = (byte)(key[8 + i] ^ privParams[i]);
#pragma warning disable SYSLIB0021
            using var des = DES.Create(); des.Key = key[..8];
#pragma warning restore SYSLIB0021
            return des.DecryptCbc(cipher, iv, PaddingMode.None);
        }
        catch (CryptographicException) { return null; }
    }

    /// <summary>
    /// AES-128 in 128-bit CFB mode as SNMP uses it (RFC 3826): a stream cipher, so any length and no padding.
    /// .NET's CFB only takes whole blocks, so it is built here from single-block AES.
    /// </summary>
    private static byte[] AesCfb(Aes aes, byte[] iv, byte[] input, bool encrypt)
    {
        var output = new byte[input.Length];
        var register = (byte[])iv.Clone();
        var stream = new byte[16];
        for (int pos = 0; pos < input.Length; pos += 16)
        {
            aes.EncryptEcb(register, stream, PaddingMode.None);
            int n = Math.Min(16, input.Length - pos);
            for (int i = 0; i < n; i++) output[pos + i] = (byte)(input[pos + i] ^ stream[i]);
            // The next block's register is this block's ciphertext.
            (encrypt ? output : input).AsSpan(pos, n).CopyTo(register);
        }
        return output;
    }

    private static byte[] AesIv(int boots, int time, byte[] salt)
    {
        var iv = new byte[16];
        BinaryPrimitives.WriteInt32BigEndian(iv, boots);
        BinaryPrimitives.WriteInt32BigEndian(iv.AsSpan(4), time);
        salt.AsSpan(0, Math.Min(8, salt.Length)).CopyTo(iv.AsSpan(8));
        return iv;
    }

    // ── Responses ───────────────────────────────────────────────────────────

    private List<SnmpValue>? Parse(byte[] b, int wantedId, out bool timeWindow, bool discovery = false)
    {
        timeWindow = false;
        var r = new Ber.Reader(b);
        if (!r.Next(out byte tag, out var msg) || tag != 0x30) return null;
        var m = new Ber.Reader(msg);
        if (!m.Next(out tag, out var ver) || tag != 0x02) return null;
        int version = (int)Ber.Long(ver);
        ReadOnlyMemory<byte> pdu;
        if (version == 3)
        {
            if (!m.Next(out _, out var global)) return null;
            var g = new Ber.Reader(global);
            g.Next(out _, out _); g.Next(out _, out _);
            if (!g.Next(out _, out var flagsBytes) || flagsBytes.Length < 1) return null;
            byte flags = flagsBytes.Span[0];
            if (!m.Next(out _, out var secOctets)) return null;
            var s = new Ber.Reader(secOctets);
            if (!s.Next(out _, out var secSeq)) return null;
            var sp = new Ber.Reader(secSeq);
            sp.Next(out _, out var engine); sp.Next(out _, out var boots); sp.Next(out _, out var time);
            sp.Next(out _, out _); sp.Next(out _, out _); sp.Next(out _, out var privParams);
            if (engine.Length > 0)
            {
                bool changed = !_engineId.AsSpan().SequenceEqual(engine.Span);
                _engineId = engine.ToArray();
                _boots = (int)Ber.Long(boots); _time = (int)Ber.Long(time); _timeAt = DateTime.UtcNow;
                if (changed && !discovery && _cred.Auth != SnmpAuth.None)
                {
                    _authKey = Localize(PasswordToKey(_cred.AuthPassword, _cred.Auth), _engineId, _cred.Auth);
                    if (_cred.Priv != SnmpPriv.None) _privKey = Localize(PasswordToKey(_cred.PrivPassword, _cred.Auth), _engineId, _cred.Auth);
                }
            }
            if (!m.Next(out tag, out var scoped)) return null;
            if ((flags & 2) != 0 && tag == 0x04)
            {
                if (_privKey is null) return null;
                var plain = Decrypt(scoped.ToArray(), privParams.ToArray(), (int)Ber.Long(boots), (int)Ber.Long(time));
                if (plain is null) return null;
                var pr = new Ber.Reader(plain);
                if (!pr.Next(out tag, out scoped) || tag != 0x30) return null;
            }
            else if (tag != 0x30) return null;
            var sc = new Ber.Reader(scoped);
            sc.Next(out _, out _); sc.Next(out _, out _);
            if (!sc.Next(out tag, out pdu)) return null;
            if (tag == 0xA8)  // Report: discovery answer, or an error such as "not in time window" / "unknown user"
            {
                var vals = Values(pdu, out _);
                timeWindow = vals?.Any(v => v.Oid == "1.3.6.1.6.3.15.1.1.2.0") == true; // usmStatsNotInTimeWindows
                return null;
            }
        }
        else
        {
            if (!m.Next(out _, out _)) return null; // community
            if (!m.Next(out tag, out pdu)) return null;
        }
        if (tag != 0xA2) return null;
        var values = Values(pdu, out int reqId);
        return reqId == wantedId ? values : null;
    }

    private static List<SnmpValue>? Values(ReadOnlyMemory<byte> pdu, out int requestId)
    {
        requestId = 0;
        var p = new Ber.Reader(pdu);
        if (!p.Next(out _, out var id)) return null;
        requestId = (int)Ber.Long(id);
        if (!p.Next(out _, out var err)) return null;
        p.Next(out _, out _);
        if (Ber.Long(err) != 0) return null;
        if (!p.Next(out byte tag, out var list) || tag != 0x30) return null;
        var result = new List<SnmpValue>();
        var l = new Ber.Reader(list);
        while (l.Next(out tag, out var vb))
        {
            if (tag != 0x30) continue;
            var v = new Ber.Reader(vb);
            if (!v.Next(out tag, out var oid) || tag != 0x06) continue;
            if (!v.Next(out tag, out var val)) continue;
            result.Add(new SnmpValue(Snmp.DecodeOid(oid.Span), tag, val.ToArray()));
        }
        return result;
    }
}

/// <summary>Minimal BER (ASN.1) encoding and reading for SNMP.</summary>
internal static class Ber
{
    public static byte[] Tlv(byte tag, byte[] value)
    {
        int n = value.Length;
        byte[] len = n < 0x80 ? [(byte)n] : n < 0x100 ? [0x81, (byte)n] : n < 0x10000 ? [0x82, (byte)(n >> 8), (byte)n] : [0x83, (byte)(n >> 16), (byte)(n >> 8), (byte)n];
        return [tag, .. len, .. value];
    }

    public static byte[] Seq(byte[] content) => Tlv(0x30, content);
    public static byte[] Octets(byte[] v) => Tlv(0x04, v);

    public static byte[] Int(long v)
    {
        var bytes = new List<byte>();
        do { bytes.Insert(0, (byte)v); v >>= 8; } while (v != 0 && v != -1);
        if (v == 0 && (bytes[0] & 0x80) != 0) bytes.Insert(0, 0);
        if (v == -1 && (bytes[0] & 0x80) == 0) bytes.Insert(0, 0xFF);
        return Tlv(0x02, bytes.ToArray());
    }

    public static byte[] Oid(string oid)
    {
        var parts = oid.Trim('.').Split('.').Select(ulong.Parse).ToArray();
        var body = new List<byte> { (byte)(parts[0] * 40 + (parts.Length > 1 ? parts[1] : 0)) };
        foreach (var p in parts.Skip(2))
        {
            var stack = new Stack<byte>();
            ulong x = p;
            stack.Push((byte)(x & 0x7F));
            while ((x >>= 7) > 0) stack.Push((byte)(0x80 | (x & 0x7F)));
            body.AddRange(stack);
        }
        return Tlv(0x06, body.ToArray());
    }

    public static long Long(ReadOnlyMemory<byte> v)
    {
        var s = v.Span;
        if (s.Length == 0) return 0;
        long r = (s[0] & 0x80) != 0 ? -1 : 0;
        foreach (var b in s) r = r << 8 | b;
        return r;
    }

    public struct Reader(ReadOnlyMemory<byte> data)
    {
        private int _pos;

        public bool Next(out byte tag, out ReadOnlyMemory<byte> value)
        {
            tag = 0; value = default;
            var b = data.Span;
            if (_pos + 2 > b.Length) return false;
            tag = b[_pos++];
            int l = b[_pos++];
            if ((l & 0x80) != 0)
            {
                int n = l & 0x7F;
                if (n is 0 or > 4 || _pos + n > b.Length) return false;
                l = 0;
                for (int i = 0; i < n; i++) l = l << 8 | b[_pos++];
            }
            if (l < 0 || _pos + l > b.Length) return false;
            value = data.Slice(_pos, l);
            _pos += l;
            return true;
        }
    }
}
