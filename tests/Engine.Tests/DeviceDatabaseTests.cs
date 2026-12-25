namespace DOrlos.Network.Tests;

public class DeviceDatabaseTests
{
    private static DeviceDatabase Db => DeviceDatabase.Shared;

    [Fact]
    public void Loads_models_and_family_prefixes()
    {
        Assert.True(Db.ModelCount > 10_000, $"only {Db.ModelCount} models");
        Assert.True(Db.FamilyPrefixCount > 0);
    }

    [Fact]
    public void Exact_model_id_names_the_model()
    {
        var id = Db.Identify("1.3.6.1.4.1.9.1.694");   // Catalyst 2960-24
        Assert.NotNull(id);
        Assert.Equal(SnmpMatch.Model, id.Match);
        Assert.Equal("Cisco", id.Brand);
        Assert.Equal(DeviceType.NetworkEquipment, id.Type);
        Assert.Equal("catalyst296024", id.Model);
        Assert.Contains("2960", id.DisplayName);
    }

    [Theory]
    [InlineData(".1.3.6.1.4.1.9.1.694")]
    [InlineData("iso.3.6.1.4.1.9.1.694")]
    [InlineData(" 1.3.6.1.4.1.9.1.694 ")]
    public void Accepts_the_common_ways_an_id_is_written(string oid) =>
        Assert.Equal(SnmpMatch.Model, Db.Identify(oid)?.Match);

    [Fact]
    public void Unknown_model_under_a_family_prefix_names_the_family()
    {
        var id = Db.Identify("1.3.6.1.4.1.12356.112.100.999999");
        Assert.NotNull(id);
        Assert.Equal(SnmpMatch.Family, id.Match);
        Assert.Equal("fortinet-fortiadc", id.FamilyId);
    }

    [Fact]
    public void Unknown_model_of_a_known_maker_names_the_maker()
    {
        var id = Db.Identify("1.3.6.1.4.1.9.999999.1");
        Assert.NotNull(id);
        Assert.Equal("Cisco", id.Brand);
    }

    // Symmetricom/Microsemi time servers (enterprise 9070) were once filed as a Hikvision family, because a LibreNMS
    // definition listed a Hikvision prefix beside them (0.50.1). They must name their own maker, and Hikvision's
    // own enterprise must still name Hikvision.
    [Theory]
    [InlineData("1.3.6.1.4.1.9070.1.2.5.7.7")]   // TimeProvider 4100
    [InlineData("1.3.6.1.4.1.9070.1.2.5.7.4")]   // SyncServer S600
    [InlineData("1.3.6.1.4.1.9070.1.2.5")]       // TimeProvider 5000
    public void Time_servers_are_not_filed_under_Hikvision(string oid)
    {
        var id = Db.Identify(oid);
        Assert.NotNull(id);
        Assert.DoesNotContain("Hikvision", id.Brand, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Symmetricom", id.Brand, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Hikvision_enterprise_still_names_Hikvision() =>
        Assert.Contains("Hikvision", Db.Identify("1.3.6.1.4.1.39165.1.999")?.Brand ?? "", StringComparison.OrdinalIgnoreCase);

    [Theory]
    [InlineData("1.3.6.1.4.1.8072.3.2.10")]   // net-snmp on Linux: any maker
    [InlineData("1.3.6.1.4.1.4294967.1")]     // nobody
    [InlineData("1.3.6.1.2.1.1")]             // not under enterprises
    [InlineData("")]
    [InlineData(null)]
    public void Generic_or_unknown_ids_name_nothing(string? oid) => Assert.Null(Db.Identify(oid));

    [Fact]
    public void Enterprise_number_is_read_from_the_id()
    {
        Assert.Equal(9, DeviceDatabase.Enterprise("1.3.6.1.4.1.9.1.694"));
        Assert.Equal(12356, DeviceDatabase.Enterprise("1.3.6.1.4.1.12356"));
        Assert.Null(DeviceDatabase.Enterprise("1.3.6.1.2.1.1"));
    }

    [Fact]
    public void UnknownBrand_StillNamesMakerFromIana()
    {
        var id = DeviceDatabase.Shared.Identify("1.3.6.1.4.1.2590.1.1"); // Minolta Co., Ltd.: no researched family
        Assert.NotNull(id);
        Assert.Equal(SnmpMatch.Maker, id!.Match);
        Assert.Equal("Minolta", id.Brand);
        Assert.Equal("Brother Industries, Ltd.", DeviceDatabase.Shared.EnterpriseOwner(2435));
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.1552.20.14.3.3650", "canon-production-oce", DeviceType.Printer, "ColorWave 650")]
    [InlineData("1.3.6.1.4.1.10418.17.1.4", "avocent-pm-pdu", DeviceType.Ups, "PM2024")]
    [InlineData("1.3.6.1.4.1.2925.8", "cyclades-alterpath", DeviceType.ServerManagement, "ACS5000")]
    [InlineData("1.3.6.1.4.1.21317.1.3.2.1", "aten-pe-pdu", DeviceType.Ups, "PN9108")]
    public void GptMakerMibs_NameTheModel(string oid, string family, DeviceType type, string model)
    {
        var id = DeviceDatabase.Shared.Identify(oid);
        Assert.NotNull(id);
        Assert.Equal(SnmpMatch.Model, id!.Match);
        Assert.Equal(family, id.FamilyId);
        Assert.Equal(type, id.Type);
        Assert.Contains(model, id.Model);
    }

    [Fact]
    public void HpnSwitchBranch_IsAFamilyWithoutModel()
    {
        var id = DeviceDatabase.Shared.Identify("1.3.6.1.4.1.11.2.3.7.15.1.1.999");
        Assert.Equal(SnmpMatch.Family, id!.Match);
        Assert.Equal("hpe-hpn-switch", id.FamilyId);
    }
}
