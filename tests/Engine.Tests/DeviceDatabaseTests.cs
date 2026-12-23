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
}
