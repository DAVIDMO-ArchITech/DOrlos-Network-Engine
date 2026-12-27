using System.Text;

namespace DOrlos.Network;

public sealed record SnmpInfo(string? Name, string? Description, string? Location, string? Contact, string? ObjectId);

/// <summary>
/// The SNMP "system" group (UDP 161), through <see cref="SnmpClient"/> (v1, v2c and v3). Managed switches, printers,
/// UPS cards, NAS boxes and servers usually answer with their model and firmware. Read-only: it never changes anything.
/// </summary>
public static class Snmp
{
    public const string SysDescr = "1.3.6.1.2.1.1.1.0", SysObjectId = "1.3.6.1.2.1.1.2.0", SysContact = "1.3.6.1.2.1.1.4.0",
                        SysName = "1.3.6.1.2.1.1.5.0", SysLocation = "1.3.6.1.2.1.1.6.0";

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

    /// <summary>The dotted text of a BER-encoded object identifier.</summary>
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
}
