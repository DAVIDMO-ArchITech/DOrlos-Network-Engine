namespace DOrlos.Network;

/// <summary>
/// Everything a scan learned about one device, in the engine's own types: what <see cref="DeviceClassifier"/> weighs
/// and what <see cref="EvidenceBuilder"/> turns into facts. Each app fills it from its own record of the device.
/// </summary>
public sealed class DeviceClues
{
    /// <summary>The PC running the scan.</summary>
    public bool IsThisPc { get; init; }
    /// <summary>The default gateway of the network it was found on.</summary>
    public bool IsGateway { get; init; }
    public int? Ttl { get; init; }
    public IReadOnlyCollection<int> OpenPorts { get; init; } = [];

    public string? NetBiosName { get; init; }
    public string? DnsName { get; init; }
    /// <summary>Where the DNS name came from when not reverse DNS (for example "DHCP lease").</summary>
    public string? DnsSource { get; init; }
    public string? MdnsName { get; init; }

    /// <summary>"AA:BB:CC:DD:EE:FF", when known.</summary>
    public string? Mac { get; init; }
    /// <summary>How the MAC was learned ("ARP", "This PC", "SNMP", ...).</summary>
    public string? MacSource { get; init; }
    /// <summary>The MAC block's entry in the maker database, when the MAC is known and registered.</summary>
    public OuiInfo? Oui { get; init; }
    /// <summary>The maker shown for the MAC (the registered vendor, or a note for a private address).</summary>
    public string? Vendor { get; init; }
    /// <summary>A locally administered (randomized) MAC, the kind phones use on Wi-Fi.</summary>
    public bool RandomizedMac { get; init; }

    public UpnpInfo? Upnp { get; init; }
    public SnmpInfo? Snmp { get; init; }
    /// <summary>The device database's answer for the SNMP sysObjectID.</summary>
    public DeviceIdentity? SnmpIdentity { get; init; }
    public PrinterInfo? Printer { get; init; }
    public IReadOnlyList<DiscoveryInfo> Discovery { get; init; } = [];
    public IReadOnlyList<WebInfo> Web { get; init; } = [];
    /// <summary>The first line a service sends on connect, by port.</summary>
    public IReadOnlyDictionary<int, string> Banners { get; init; } = new Dictionary<int, string>();

    /// <summary>The switch port the device sits on.</summary>
    public DeviceLocation? Location { get; init; }
    public IReadOnlyList<string> Ipv6 { get; init; } = [];
    /// <summary>The methods that found it ("Ping", "ARP", "TCP", ...).</summary>
    public IReadOnlyList<string> FoundBy { get; init; } = [];
    /// <summary>When the clues were collected; facts are stamped with it.</summary>
    public DateTime Seen { get; init; }
}

/// <summary>What <see cref="DeviceClassifier"/> made of a device's clues.</summary>
/// <param name="Type">The winning type, or Unknown when nothing voted.</param>
/// <param name="Confidence">"High", "Medium" or "Low"; null when Unknown.</param>
/// <param name="Reason">The strongest clue behind the winner.</param>
/// <param name="Votes">Every vote cast, strongest first (kept so apps can explain the answer).</param>
/// <param name="Os">The best guess at the operating system, or null.</param>
public sealed record DeviceVerdict(DeviceType Type, string? Confidence, string? Reason, IReadOnlyList<TypeVote> Votes, string? Os);
