using System.Text.Json;
using System.Text.Json.Serialization;

namespace DOrlos.Network;

/// <summary>
/// A saved scan in the shared .mnscan format, as D.Orlo's Multi-Net Scanner writes it, read by any app on the engine.
/// Version 2 carries the classifier's votes and the evidence (every fact with its source, confidence and time).
/// Version 1 files still open: their votes and evidence are worked out again from the facts they do have.
/// </summary>
public sealed class SharedScan
{
    /// <summary>The newest format version this engine reads.</summary>
    public const int CurrentVersion = 2;

    public string? App { get; set; }
    public int Version { get; set; } = 1;
    public DateTime Saved { get; set; }
    /// <summary>Every target scanned, one per line.</summary>
    public string? Targets { get; set; }
    public List<ScannedDevice> Hosts { get; set; } = [];

    /// <summary>The devices that answered.</summary>
    public IEnumerable<ScannedDevice> Alive => Hosts.Where(h => h.IsAlive);

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static SharedScan Read(string path) => Parse(File.ReadAllText(path));

    /// <summary>Reads a scan from its JSON text. Throws <see cref="InvalidDataException"/> when it isn't one.</summary>
    public static SharedScan Parse(string json)
    {
        SharedScan? scan;
        try { scan = JsonSerializer.Deserialize<SharedScan>(json, JsonOptions); }
        catch (JsonException ex) { throw new InvalidDataException("Not a scan file: " + ex.Message, ex); }
        if (scan is null || scan.Hosts.Count == 0 && scan.App is null) throw new InvalidDataException("Not a scan file.");
        if (scan.Version > CurrentVersion)
            throw new InvalidDataException($"This scan was saved in format {scan.Version}; this version of the engine reads up to {CurrentVersion}.");
        foreach (var h in scan.Hosts) h.Complete();
        return scan;
    }
}

/// <summary>One device in a <see cref="SharedScan"/>: what was found about it and what the scan made of it.</summary>
public sealed class ScannedDevice
{
    public string Ip { get; set; } = "";
    /// <summary>"Alive", "Dead" or "Scanning" when it was saved.</summary>
    public string? Status { get; set; }
    public bool IsAlive => string.Equals(Status, "Alive", StringComparison.OrdinalIgnoreCase);
    public DateTime ScannedAt { get; set; }
    public List<string> FoundBy { get; set; } = [];
    public double? PingMs { get; set; }
    public int? Ttl { get; set; }

    public string? DnsName { get; set; }
    public string? DnsSource { get; set; }
    public string? NetBiosName { get; set; }
    public string? MdnsName { get; set; }

    public string? Mac { get; set; }
    public string? MacSource { get; set; }
    public string? Vendor { get; set; }
    public string? VendorShort { get; set; }
    public bool RandomizedMac { get; set; }

    public List<int> OpenPorts { get; set; } = [];
    public DeviceLocation? Location { get; set; }
    public List<string> Ipv6 { get; set; } = [];
    public List<WebInfo> Web { get; set; } = [];
    public Dictionary<int, string> Banners { get; set; } = [];
    public SnmpInfo? Snmp { get; set; }
    public DeviceIdentity? SnmpIdentity { get; set; }
    public PrinterInfo? Printer { get; set; }
    public UpnpInfo? Upnp { get; set; }
    public List<DiscoveryInfo> Discovery { get; set; } = [];

    public DeviceType DeviceType { get; set; }
    public string? DeviceConfidence { get; set; }
    public string? DeviceReason { get; set; }
    public string? OsGuess { get; set; }
    public bool IsGateway { get; set; }
    public bool IsThisPc { get; set; }
    public List<TypeVote> TypeVotes { get; set; } = [];
    public List<Evidence> Evidence { get; set; } = [];
    public string? Comment { get; set; }

    /// <summary>The name to show: NetBIOS, then DNS, Bonjour, SNMP, UPnP and discovery names, first one found. A Bonjour
    /// name that is only the device's serial number (Rokus do this) is skipped.</summary>
    public string Name
    {
        get
        {
            var bonjour = MdnsName?.Split('.')[0];
            if (bonjour is not null && (string.Equals(bonjour, Printer?.Serial, StringComparison.OrdinalIgnoreCase)
                || Discovery.Any(d => string.Equals(bonjour, d.Serial, StringComparison.OrdinalIgnoreCase)))) bonjour = null;
            return new[] { NetBiosName, DnsName?.Split('.')[0], bonjour, Snmp?.Name, Upnp?.FriendlyName }
                .Concat(Discovery.Select(d => d.Name)).FirstOrDefault(n => !string.IsNullOrWhiteSpace(n)) ?? "";
        }
    }

    /// <summary>The clues in engine form, for <see cref="DeviceClassifier"/> and <see cref="EvidenceBuilder"/>.</summary>
    public DeviceClues ToClues(OuiInfo? oui = null) => new()
    {
        IsThisPc = IsThisPc, IsGateway = IsGateway, Ttl = Ttl, OpenPorts = OpenPorts,
        NetBiosName = NetBiosName, DnsName = DnsName, DnsSource = DnsSource, MdnsName = MdnsName,
        Mac = Mac, MacSource = MacSource, Oui = oui, Vendor = Vendor, RandomizedMac = RandomizedMac,
        Upnp = Upnp, Snmp = Snmp, SnmpIdentity = SnmpIdentity, Printer = Printer, Discovery = Discovery, Web = Web, Banners = Banners,
        Location = Location, Ipv6 = Ipv6, FoundBy = FoundBy, Seen = ScannedAt,
    };

    /// <summary>Fills in what a version 1 file lacks: the classifier's votes and the evidence.</summary>
    internal void Complete()
    {
        if (IsAlive && TypeVotes.Count == 0)
        {
            OuiInfo? oui = null;
            if (MacAddress.TryParse(Mac, out var mac))
            {
                oui = OuiDatabase.Shared.Lookup(mac);
                RandomizedMac = MacAddress.IsLocallyAdministered(mac) && oui is null; // CID blocks and virtual NICs (QEMU 52:54:00) are locally administered too
                if (oui != null) { Vendor ??= oui.Vendor; VendorShort ??= oui.ShortName; }
            }
            var saidOs = OsGuess;
            var verdict = DeviceClassifier.Classify(ToClues(oui));
            TypeVotes = [.. verdict.Votes];
            DeviceType = verdict.Type;
            DeviceConfidence = verdict.Confidence;
            DeviceReason = verdict.Reason;
            // The PC that made the scan keeps the OS it reported; the classifier would answer for the PC reading the file.
            OsGuess = IsThisPc ? saidOs : verdict.Os ?? saidOs;
        }
        if (Evidence.Count == 0) Evidence = EvidenceBuilder.Build(ToClues(), TypeVotes, OsGuess);
    }
}
