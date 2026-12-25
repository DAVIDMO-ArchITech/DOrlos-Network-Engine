using System.Text;
using DOrlos.Network;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DOrlos.Network.Tests;

public class ReferenceDbTests
{
    // ── The built-in database ──

    [Fact]
    public void Built_in_database_opens_and_has_the_schema_version()
    {
        using var db = ReferenceDb.Open();
        using var c = db.CreateCommand();
        c.CommandText = "SELECT value FROM meta WHERE key = 'schema_version'";
        Assert.Equal(ReferenceBuilder.SchemaVersion.ToString(), c.ExecuteScalar());
    }

    [Theory]
    [InlineData(3389, "RDP")]
    [InlineData(22, "SSH")]
    [InlineData(9100, "Printing (JetDirect)")]
    [InlineData(37777, "Dahua")]
    public void Our_names_are_the_best_known_service(int port, string shortName)
    {
        var info = PortDatabase.Shared.Lookup(port);
        Assert.Equal(shortName, info.Best?.Short);
        Assert.Equal(PortSource.Known, info.Best?.Source);
    }

    [Fact]
    public void Iana_fills_ports_we_have_no_name_for()
    {
        var best = PortDatabase.Shared.Lookup(3260).Best;   // iSCSI
        Assert.NotNull(best);
        Assert.Equal(PortSource.Iana, best!.Source);
        Assert.Equal("iscsi-target", best.Short);
    }

    [Fact]
    public void Our_row_absorbs_the_matching_iana_assignment()
    {
        var ssh = PortDatabase.Shared.Lookup(22);
        Assert.True(ssh.Best!.Official);
        Assert.DoesNotContain(ssh.Services.Skip(1), s => s.Short == "ssh");
    }

    [Fact]
    public void Udp_and_tcp_are_separate()
    {
        Assert.Equal("SNMP", PortDatabase.Shared.Short(161, PortProto.Udp));
        Assert.Equal("mDNS", PortDatabase.Shared.Short(5353, PortProto.Udp));
    }

    [Fact]
    public void Unassigned_ports_still_get_a_range()
    {
        var info = PortDatabase.Shared.Lookup(65001);
        Assert.Contains("Dynamic", info.RangeName);
        Assert.Null(info.Best);
        Assert.Equal("65001", PortDatabase.Shared.Describe(65001));
    }

    [Fact]
    public void Port_names_follow_what_the_device_told_us()
    {
        var db = PortDatabase.Shared;
        // Its maker first: a Hikvision camera's 8000 is Hikvision's port, not alternate web.
        Assert.Equal("8000 (Hikvision)", db.Describe(8000, DeviceType.SecurityCamera, "Hikvision Digital Technology Co.,Ltd."));
        // Then its device type: a recorder of unknown make still gets the recorder meaning.
        Assert.Equal("Hikvision", db.Short(8000, DeviceType.Nvr, null));
        Assert.Equal("RouterOS proxy", db.Short(8080, DeviceType.Router, null));
        // Otherwise the usual ranking, and short makers ("HP") never match by accident.
        Assert.Equal("8000 (HTTP-alt)", db.Describe(8000, DeviceType.Server, "HP"));
        Assert.Equal(db.Describe(8000), db.Describe(8000, DeviceType.Unknown, null));
        Assert.Equal("65001", db.Describe(65001, DeviceType.Nvr, "Hikvision"));
    }

    [Fact]
    public void Smoke_test_ports_have_their_real_meanings()
    {
        var db = PortDatabase.Shared;
        Assert.Equal("1443 (Sonos)", db.Describe(1443, DeviceType.SmartSpeaker, "Sonos"));
        Assert.Equal("4070 (HID VertX)", db.Describe(4070, DeviceType.AccessControl, "HID Global"));
        Assert.Equal("4070 (Spotify Connect)", db.Describe(4070, DeviceType.SmartSpeaker, "Sonos"));
        Assert.Equal("HID discovery", db.Short(4070, PortProto.Udp));
        // The official names stay, ranked after ours.
        Assert.Contains(db.Lookup(1443).Services, s => s.Source == PortSource.Iana && s.Short == "ies-lm");
        // The FortiGate family's usual ports, from Fortinet's incoming-ports table, feed the smart second pass.
        Assert.Superset(new HashSet<int> { 22, 80, 443, 541, 703, 8013 }, DeviceDatabase.Shared.LikelyPorts("fortinet-fortigate", DeviceType.Firewall).ToHashSet());
    }

    [Fact]
    public void Knowledge_lists_keep_every_port_the_apps_had()
    {
        // 0.50.4 moved the apps' own hard-coded lists here. Each list must hold at least what every copy held, so no app
        // gets fewer results than before.
        static void Has(PortList l, params int[] old) => Assert.Superset(old.ToHashSet(), l.Numbers().ToHashSet());
        Has(PortLists.WebPages, 80, 81, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 7547, 8880);       // Scanner + engine
        Has(PortLists.SecureWebPages, 443, 8443, 4433, 5001, 10443, 4443, 8843, 7443, 9443, 11443);       // Scanner + engine
        Has(PortLists.Greeting, 21, 22, 23, 25, 110, 143, 587, 3306, 5900, 5901);                          // Banners (less TLS/binary, which never greet)
        Has(PortLists.DeviceServices, 8008, 8443, 7000, 8060, 631, 3493);
        Has(PortLists.Knock, 80, 443, 445, 22, 3389, 135, 139, 62078);
        Has(PortLists.Retry, 21, 22, 23, 53, 80, 443, 445, 631, 3389, 5000, 5900, 8080, 8443, 9100);
        Assert.Equal(PortLists.Greeting.Numbers(), Banners.Ports);
        Assert.Equal(PortLists.DeviceServices.Numbers(), DeviceProbes.Ports);
    }

    [Fact]
    public void Ranges_from_iana_cover_their_ports()
    {
        // X11 is registered as 6000-6063.
        Assert.Contains(PortDatabase.Shared.Lookup(6010).Services, s => s.IsRange && s.Short.StartsWith("x11", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Service_names_decode_mdns_types()
    {
        Assert.NotNull(PortDatabase.Shared.ServiceName("_ipp._tcp"));
        Assert.NotNull(PortDatabase.Shared.ServiceName("googlecast"));
        Assert.Null(PortDatabase.Shared.ServiceName("_definitely-not-a-service._tcp"));
    }

    [Fact]
    public void Port_lists_include_the_presets_and_the_server_list()
    {
        Assert.Equal(["quick", "standard", "deep", "every", "server"], PortLists.All.Where(l => l.Kind != "probe").Select(l => l.Name));
        Assert.Equal(PortLists.Standard.Ports, PortLists.Server.Ports);
        Assert.Contains("3389", PortLists.Quick.Ports);
        Assert.DoesNotContain(PortLists.Presets, l => l.Name == "server");
    }

    [Fact]
    public void Brands_carry_enterprise_numbers()
    {
        using var db = ReferenceDb.Open();
        using var c = db.CreateCommand();
        c.CommandText = "SELECT b.name FROM brand_enterprise e JOIN brand b ON b.id = e.brand_id WHERE e.enterprise = 318";
        Assert.Contains("APC", (string)c.ExecuteScalar()!);
    }

    // ── The builder's checks ──

    private const string Iana = "Service Name,Port Number,Transport Protocol,Description,Assignee,Contact,Registration Date,Modification Date,Reference,Service Code,Unauthorized Use Reported,Assignment Notes\n" +
                                "ssh,22,tcp,The Secure Shell (SSH) Protocol,,,,,,,,\n" +
                                "http-alt,8080,tcp,HTTP Alternate (see port 80),,,,,,,,\n" +
                                "x11,6000-6063,tcp,X Window System,,,,,,,,\n" +
                                "ipp,631,tcp,IPP (Internet Printing Protocol),,,,,,,,\n" +
                                "googlecast,,,Google Cast,,,,,,,,\n";

    private static ReferenceBuilder.Result Build(string ports, string devices = "", string lists = "{\"lists\":[{\"name\":\"quick\",\"ports\":\"22,80\"}]}", string? path = null)
    {
        path ??= Path.Combine(Path.GetTempPath(), $"refdb-test-{Guid.NewGuid():N}.db");
        try { return ReferenceBuilder.Build(new(Encoding.UTF8.GetBytes(Iana), ports, lists, "", devices, []), path); }
        finally { if (File.Exists(path) && path.Contains("refdb-test-")) File.Delete(path); }
    }

    private const string Good = """{"port":8080,"proto":"tcp","rank":1,"service":"Alternate web","short":"HTTP-alt","category":"web","confidence":"documented","source":"https://example.com/a"}""";

    [Fact]
    public void A_good_row_builds()
    {
        var r = Build(Good);
        Assert.True(r.Ok, string.Join("\n", r.Errors));
        Assert.Equal(1, r.Counts["Known port services"]);
    }

    [Theory]
    [InlineData("\"category\":\"web\"", "\"category\":\"webby\"", "category")]
    [InlineData("\"proto\":\"tcp\"", "\"proto\":\"icmp\"", "proto")]
    [InlineData("\"confidence\":\"documented\"", "\"confidence\":\"sure\"", "confidence")]
    [InlineData(",\"source\":\"https://example.com/a\"", "", "source")]
    public void Bad_rows_are_rejected(string from, string to, string mentions)
    {
        var r = Build(Good.Replace(from, to));
        Assert.False(r.Ok);
        Assert.Contains(r.Errors, e => e.Contains(mentions));
    }

    [Fact]
    public void Two_rank_one_rows_on_a_port_are_rejected()
    {
        var r = Build(Good + "\n" + Good.Replace("Alternate web", "Tomcat").Replace("HTTP-alt", "Tomcat"));
        Assert.False(r.Ok);
        Assert.Contains(r.Errors, e => e.Contains("exactly one rank 1"));
    }

    [Fact]
    public void Device_rows_need_a_known_type_and_unique_ids()
    {
        const string dev = """{"id":"x-cam","type":"SecurityCamera","vendor":"X","family":"X cam","description":"A camera.","confidence":"documented","source":"https://example.com/b","ports_tcp":[80,554],"mdns":["_rtsp._tcp"]}""";
        Assert.True(Build(Good, dev).Ok);
        Assert.False(Build(Good, dev + "\n" + dev).Ok);
        Assert.False(Build(Good, dev.Replace("SecurityCamera", "Toaster")).Ok);
        Assert.False(Build(Good, dev.Replace("}", ",\"snmp_objectid\":[\"9.1.2\"]}")).Ok);
        Assert.False(Build(Good, dev.Replace("}", ",\"models\":[{\"model\":\"A\",\"oid\":\"1.3.6.1.4.1.9.1.1\",\"status\":\"old\"}]}")).Ok);
    }

    [Fact]
    public void Built_file_holds_devices_signals_ports_and_talk()
    {
        var path = Path.Combine(Path.GetTempPath(), $"refdb-keep-{Guid.NewGuid():N}.db");
        const string dev = """{"id":"x-ups","type":"Ups","vendor":"X Power","family":"X card","description":"A UPS card.","confidence":"documented","source":"https://example.com/c","snmp_enterprise":[318],"snmp_objectid":["1.3.6.1.4.1.318.1.3"],"models":[{"model":"AP9630","oid":"1.3.6.1.4.1.318.1.3.27","status":"current"},{"model":"AP9617","oid":"1.3.6.1.4.1.318.1.3.10","status":"end-of-support"}],"ports_tcp":[80,443],"ports_udp":[161],"special":["Telnet on by default"],"talk":[{"via":"snmp","port":161,"proto":"udp","access":"read-only","gives":["model","battery"],"where":"UPS-MIB"}]}""";
        try
        {
            var r = ReferenceBuilder.Build(new(Encoding.UTF8.GetBytes(Iana), Good, "{\"lists\":[]}", "", dev, []), path);
            Assert.True(r.Ok, string.Join("\n", r.Errors));
            using var db = ReferenceDb.OpenFile(path);
            Assert.Equal(1L, Scalar(db, "SELECT COUNT(*) FROM device_signal WHERE kind='snmp_enterprise' AND pattern='318'"));
            Assert.Equal(3L, Scalar(db, "SELECT COUNT(*) FROM device_port WHERE family_id='x-ups'"));
            Assert.Equal(1L, Scalar(db, "SELECT COUNT(*) FROM device_signal WHERE kind='snmp_objectid' AND pattern='1.3.6.1.4.1.318.1.3'"));
            Assert.Equal("AP9630", Scalar(db, "SELECT model FROM device_model WHERE sys_object_id='1.3.6.1.4.1.318.1.3.27'"));
            Assert.Equal("end-of-support", Scalar(db, "SELECT status FROM device_model WHERE model='AP9617'"));
            Assert.Equal(2L, Scalar(db, "SELECT COUNT(*) FROM device_talk_gives"));
            Assert.Equal(1L, Scalar(db, "SELECT COUNT(*) FROM brand WHERE name='X Power'"));
            Assert.Equal("Google Cast", Scalar(db, "SELECT description FROM service_name WHERE name='googlecast'"));
        }
        finally { SqliteConnection.ClearAllPools(); File.Delete(path); }
    }

    private static object? Scalar(SqliteConnection db, string sql)
    {
        using var c = db.CreateCommand();
        c.CommandText = sql;
        return c.ExecuteScalar();
    }
}
