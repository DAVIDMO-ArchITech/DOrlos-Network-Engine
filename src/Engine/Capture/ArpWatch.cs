namespace DOrlos.Network;

/// <summary>What <see cref="ArpWatch"/> noticed.</summary>
public enum ArpAlertKind
{
    /// <summary>Two different MACs claimed the same IP address.</summary>
    Conflict,
    /// <summary>A different MAC claimed the default gateway's address: a second router, a failover, or something posing as the router.</summary>
    GatewayClaimed,
}

/// <summary>An IP address claimed by more than one MAC.</summary>
public sealed record ArpAlert(ArpAlertKind Kind, uint Ip, ulong FirstMac, ulong OtherMac, DateTime Seen)
{
    private static string Mac(ulong m) => string.Join(":", Enumerable.Range(0, 6).Select(i => ((byte)(m >> (40 - 8 * i))).ToString("X2")));

    /// <summary>Plain-language description for a status line or detail row.</summary>
    public string Text => Kind == ArpAlertKind.GatewayClaimed
        ? $"The router's address {IpUtil.ToText(Ip)} was claimed by {Mac(OtherMac)} as well as {Mac(FirstMac)}: a second router, a failover pair, or a device posing as the router."
        : $"{IpUtil.ToText(Ip)} was claimed by two devices: {Mac(FirstMac)} and {Mac(OtherMac)}. An address conflict (or a Wi-Fi extender answering for a device).";
}

/// <summary>
/// Watches ARP traffic for one IP address claimed by more than one MAC. Shared so the Scanner and the Monitor flag the
/// same things. Feed it what <see cref="PktMonListener"/> hears; it raises each IP/MAC pair once.
/// </summary>
public sealed class ArpWatch
{
    private readonly Dictionary<uint, ulong> _owner = [];
    private readonly HashSet<(uint, ulong)> _raised = [];
    private readonly HashSet<uint> _gateways;
    private readonly object _lock = new();

    /// <param name="gateways">Default gateway addresses, so their alerts say "router".</param>
    /// <param name="known">IP-to-MAC pairs already known (the neighbor table), so the first claim heard isn't trusted blindly.</param>
    public ArpWatch(IEnumerable<uint>? gateways = null, IReadOnlyDictionary<uint, ulong>? known = null)
    {
        _gateways = gateways?.ToHashSet() ?? [];
        if (known != null) foreach (var (ip, mac) in known) if (Usable(mac)) _owner[ip] = mac;
    }

    /// <summary>Records one ARP packet. Returns an alert the first time a second MAC claims an address, otherwise null.</summary>
    public ArpAlert? Observe(ArpSeen a, DateTime? when = null)
    {
        // Probes (sender IP 0.0.0.0) claim nothing; broadcast/zero MACs aren't owners.
        if (a.SenderIp == 0 || !Usable(a.SenderMac)) return null;
        lock (_lock)
        {
            if (!_owner.TryGetValue(a.SenderIp, out var first)) { _owner[a.SenderIp] = a.SenderMac; return null; }
            if (first == a.SenderMac || !_raised.Add((a.SenderIp, a.SenderMac))) return null;
            var kind = _gateways.Contains(a.SenderIp) ? ArpAlertKind.GatewayClaimed : ArpAlertKind.Conflict;
            return new ArpAlert(kind, a.SenderIp, first, a.SenderMac, when ?? DateTime.Now);
        }
    }

    /// <summary>Not zero, not broadcast, not multicast.</summary>
    private static bool Usable(ulong m) => m != 0 && m != 0xFFFF_FFFF_FFFF && (m >> 40 & 1) == 0;

    /// <summary>The first MAC seen (or known) for each address.</summary>
    public IReadOnlyDictionary<uint, ulong> Owners { get { lock (_lock) return new Dictionary<uint, ulong>(_owner); } }
}
