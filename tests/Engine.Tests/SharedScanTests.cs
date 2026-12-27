namespace DOrlos.Network.Tests;

public class SharedScanTests
{
    // A version 1 file: no votes, no evidence. The reader works both out again.
    private const string V1 = """
        { "App": "D.Orlo's Multi-Net Scanner", "Version": 1, "Saved": "2026-01-02T10:00:00",
          "Hosts": [
            { "Ip": "10.20.0.41", "Status": "Alive", "ScannedAt": "2026-01-02T09:59:00", "Ttl": 64,
              "OpenPorts": [80, 554], "DnsName": "cam-parking.office.lan",
              "Web": [ { "Url": "http://10.20.0.41/", "Status": 200, "Server": "App-webs/", "Title": "Hikvision Web Client" } ],
              "DeviceType": "Unknown" },
            { "Ip": "10.20.0.99", "Status": "Dead" }
          ] }
        """;

    [Fact]
    public void Version_1_gets_votes_and_evidence()
    {
        var s = SharedScan.Parse(V1);
        Assert.Equal(1, s.Version);
        var cam = Assert.Single(s.Alive);
        Assert.Equal(DeviceType.SecurityCamera, cam.DeviceType);
        Assert.Equal("High", cam.DeviceConfidence);
        Assert.NotEmpty(cam.TypeVotes);
        Assert.Contains(cam.Evidence, e => e.Fact == Facts.Name && e.Value == "cam-parking.office.lan" && e.Source == "Reverse DNS");
        Assert.Contains(cam.Evidence, e => e.Fact == Facts.Type && e.Value == DeviceTypes.Name(DeviceType.SecurityCamera));
        Assert.All(cam.Evidence, e => Assert.Equal(new DateTime(2026, 1, 2, 9, 59, 0), e.Seen));
        Assert.Equal("cam-parking", cam.Name);
    }

    [Fact]
    public void Version_2_keeps_what_it_saved()
    {
        var json = """
            { "App": "D.Orlo's Multi-Net Scanner", "Version": 2,
              "Hosts": [ { "Ip": "10.0.0.5", "Status": "Alive", "DeviceType": "Printer", "DeviceConfidence": "High",
                "TypeVotes": [ { "Type": "Printer", "Weight": 105, "Reason": "answers the standard Printer MIB" } ],
                "Evidence": [ { "Fact": "Model", "Value": "LaserJet M404", "Source": "Printer MIB (SNMP)", "Confidence": 95, "Seen": "2026-01-02T09:00:00" } ] } ] }
            """;
        var h = Assert.Single(SharedScan.Parse(json).Hosts);
        Assert.Equal(DeviceType.Printer, h.DeviceType);
        Assert.Single(h.TypeVotes);
        var e = Assert.Single(h.Evidence);
        Assert.Equal("LaserJet M404", e.Value);
    }

    [Fact]
    public void Newer_format_is_refused_with_a_reason()
    {
        var ex = Assert.Throws<InvalidDataException>(() => SharedScan.Parse("""{ "App": "x", "Version": 9, "Hosts": [] }"""));
        Assert.Contains("format 9", ex.Message);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{}")]
    public void Not_a_scan_file(string text) => Assert.Throws<InvalidDataException>(() => SharedScan.Parse(text));

    [Fact]
    public void Evidence_has_sources_and_no_duplicates()
    {
        var c = new DeviceClues
        {
            Mac = "44:19:B6:00:00:01", MacSource = "ARP", NetBiosName = "PRN1", Vendor = "Hikvision",
            Discovery = [new DiscoveryInfo("WSD", Name: "PRN1", Serial: "X1"), new DiscoveryInfo("WSD", Name: "PRN1")],
            FoundBy = ["Ping", "ARP"], Seen = new DateTime(2026, 1, 1),
        };
        var ev = EvidenceBuilder.Build(c, DeviceClassifier.Classify(c));
        Assert.Single(ev, e => e.Fact == Facts.Name && e.Source == "WSD");
        Assert.Contains(ev, e => e is { Fact: Facts.Mac, Confidence: 100 });
        Assert.Contains(ev, e => e is { Fact: Facts.Serial, Value: "X1" });
        Assert.All(ev, e => Assert.InRange(e.Confidence, 1, 100));
    }

    [Fact]
    public void Bonjour_name_that_is_the_serial_is_not_the_name()
    {
        var json = """
            { "App": "x", "Version": 2, "Hosts": [ { "Ip": "10.0.0.7", "Status": "Alive", "MdnsName": "X0A1B2C3D4E5.local",
              "Upnp": { "FriendlyName": "Living Room Stick" },
              "Discovery": [ { "Source": "Roku", "Serial": "X0A1B2C3D4E5", "Kind": "media" } ],
              "TypeVotes": [ { "Type": "TvMedia", "Weight": 85, "Reason": "answers Roku" } ] } ] }
            """;
        Assert.Equal("Living Room Stick", Assert.Single(SharedScan.Parse(json).Hosts).Name);
    }

    [Fact]
    public void Discovery_without_a_model_gives_a_plain_reason()
    {
        var v = DeviceClassifier.Classify(new DeviceClues { Discovery = [new DiscoveryInfo("Google Cast", Name: "Bedroom", Kind: "media")] });
        Assert.Equal("answers Google Cast", v.Reason);
    }
}
