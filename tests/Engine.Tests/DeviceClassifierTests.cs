namespace DOrlos.Network.Tests;

public class DeviceClassifierTests
{
    [Fact]
    public void Nothing_known_is_unknown()
    {
        var v = DeviceClassifier.Classify(new DeviceClues());
        Assert.Equal(DeviceType.Unknown, v.Type);
        Assert.Null(v.Confidence);
        Assert.Empty(v.Votes);
    }

    [Fact]
    public void Camera_from_web_title_and_rtsp_port()
    {
        var v = DeviceClassifier.Classify(new DeviceClues
        {
            OpenPorts = [80, 554, 8000],
            Web = [new WebInfo("http://10.0.0.41/", 200, "App-webs/", "Hikvision Web Client", null, null)],
            Ttl = 64,
        });
        Assert.Equal(DeviceType.SecurityCamera, v.Type);
        Assert.Equal("High", v.Confidence);
        Assert.Equal("web page title mentions “Hikvision”", v.Reason);
        Assert.Contains(v.Votes, x => x.Reason == "RTSP video stream port open (554)");
    }

    [Fact]
    public void Exact_snmp_model_beats_everything_but_this_pc()
    {
        var id = new DeviceIdentity(SnmpMatch.Model, "Cisco", DeviceType.NetworkEquipment, "c2960", "Catalyst 2960", "catalyst296024", null, null, null);
        var v = DeviceClassifier.Classify(new DeviceClues
        {
            Snmp = new SnmpInfo("core-sw1", "Cisco IOS Software", null, null, "1.3.6.1.4.1.9.1.716"),
            SnmpIdentity = id,
            OpenPorts = [3389],
        });
        Assert.Equal(DeviceType.NetworkEquipment, v.Type);
        Assert.Equal("Cisco IOS", v.Os);
    }

    [Fact]
    public void Services_on_a_computer_never_make_it_a_server()
    {
        // A laptop running a database and MQTT: computer ports win, the services count for almost nothing.
        var v = DeviceClassifier.Classify(new DeviceClues { OpenPorts = [135, 445, 3389, 3306, 1883, 8123], NetBiosName = "LAPTOP-7Q" });
        Assert.Equal(DeviceType.PC, v.Type);
        Assert.DoesNotContain(v.Votes, x => x.Type == DeviceType.Server);
        Assert.All(v.Votes.Where(x => x.Type == DeviceType.SmartHome), x => Assert.Equal(5, x.Weight));
    }

    [Fact]
    public void Services_back_up_a_server_the_machine_shows()
    {
        var v = DeviceClassifier.Classify(new DeviceClues { OpenPorts = [88, 389, 445, 1433], NetBiosName = "DC01" });
        Assert.Equal(DeviceType.Server, v.Type);
        Assert.Contains(v.Votes, x => x is { Type: DeviceType.Server, Weight: 5, Reason: "database server port open" });
    }

    [Fact]
    public void Gateway_that_says_firewall_is_a_firewall()
    {
        var v = DeviceClassifier.Classify(new DeviceClues
        {
            IsGateway = true,
            Web = [new WebInfo("https://10.0.0.1/", 200, null, "FortiGate", null, null)],
        });
        Assert.Equal(DeviceType.Firewall, v.Type);
        Assert.EndsWith("(and it is the network's gateway)", v.Reason);
        Assert.True(DeviceClassifier.CountsForType(v.Type, v.Votes, true, DeviceType.Router));
        Assert.Contains("Default gateway of this network", DeviceClassifier.Reasons(v.Type, v.Votes, true));
    }

    [Fact]
    public void Recorder_takes_the_camera_votes()
    {
        var v = DeviceClassifier.Classify(new DeviceClues
        {
            OpenPorts = [554, 37777],
            Discovery = [new DiscoveryInfo("ONVIF", Kind: "recorder", Maker: "Dahua", Model: "NVR4108")],
        });
        Assert.Equal(DeviceType.Nvr, v.Type);
        Assert.Null(DeviceClassifier.CloseSecond(v.Type, v.Votes, false));
    }

    [Fact]
    public void Close_second_is_reported()
    {
        // Printer naming (70) against Cast and Android TV ports (50 + 55): 70 is over 60% of 105, so the printer is a close second.
        var v = DeviceClassifier.Classify(new DeviceClues { NetBiosName = "NPI1A2B3C", OpenPorts = [8008, 6466] });
        Assert.Equal(DeviceType.TvMedia, v.Type);
        var second = DeviceClassifier.CloseSecond(v.Type, v.Votes, false);
        Assert.NotNull(second);
        Assert.Equal(DeviceType.Printer, second.Value.Type);
    }

    [Theory]
    [InlineData("SEP0011223344AA", DeviceType.IpPhone)]
    [InlineData("BRN001122334455", DeviceType.Printer)]
    public void Maker_host_names(string name, DeviceType type) =>
        Assert.Equal(type, DeviceClassifier.Classify(new DeviceClues { NetBiosName = name }).Type);

    [Theory]
    [InlineData("SonicOS Management", DeviceType.Firewall)]
    [InlineData("WatchGuard Fireware Web UI", DeviceType.Firewall)]
    [InlineData("Arista EOS", DeviceType.NetworkEquipment)]
    [InlineData("WebFig", DeviceType.Router)]
    [InlineData("HP Embedded Web Server", DeviceType.Printer)]
    [InlineData("VMware vSphere", DeviceType.Hypervisor)]
    [InlineData("Some kettle", DeviceType.Unknown)]
    public void Text_rules_include_the_it_show_words(string text, DeviceType type) =>
        Assert.Equal(type, DeviceClassifier.TypeFromText(text));

    [Fact]
    public void Weak_mac_maker_loses_to_live_clues()
    {
        var oui = new OuiInfo("Apple, Inc.", "Apple", "US", OuiBlock.MaL, 24, DeviceType.PhoneTablet, false, false);
        var v = DeviceClassifier.Classify(new DeviceClues { Oui = oui, OpenPorts = [445, 3389], MdnsName = "Office-MacBook-Pro.local" });
        Assert.Equal(DeviceType.PC, v.Type);
        Assert.Contains(v.Votes, x => x is { Type: DeviceType.PhoneTablet, Weight: 18 });
    }

    [Fact]
    public void Randomized_mac_with_low_ttl_hints_phone()
    {
        var v = DeviceClassifier.Classify(new DeviceClues { RandomizedMac = true, Ttl = 64 });
        Assert.Equal(DeviceType.PhoneTablet, v.Type);
        Assert.Equal("Low", v.Confidence);
    }

    [Fact]
    public void Bonjour_on_a_non_apple_maker_is_not_called_apple()
    {
        var roku = new OuiInfo("Roku, Inc", "Roku", "US", OuiBlock.MaL, 24, DeviceType.TvMedia, true, false);
        Assert.Equal("Linux / Unix / embedded (TTL 64)", DeviceClassifier.GuessOs(new DeviceClues { Ttl = 64, MdnsName = "Living-Room.local", Oui = roku }));
        var apple = new OuiInfo("Apple, Inc.", "Apple", "US", OuiBlock.MaL, 24, DeviceType.PhoneTablet, false, false);
        Assert.Equal("Apple / Linux (TTL 64)", DeviceClassifier.GuessOs(new DeviceClues { Ttl = 64, MdnsName = "iPad.local", Oui = apple }));
        Assert.Equal("Apple / Linux (TTL 64)", DeviceClassifier.GuessOs(new DeviceClues { Ttl = 64, MdnsName = "phone.local" }));
    }
}
