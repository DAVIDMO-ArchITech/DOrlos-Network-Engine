using System.Text;

namespace DOrlos.Network.Tests;

public class OuiDatabaseTests
{
    private static readonly OuiDatabase Db = OuiDatabase.LoadEmbedded();

    [Fact]
    public void BuiltInDatabaseLoads()
    {
        Assert.True(Db.Count > 50_000, $"only {Db.Count} blocks");
        Assert.Equal("Built in", Db.Origin);
        Assert.Equal(64, Db.Sha256.Length);
        Assert.Contains("IEEE", Db.Sources);
    }

    [Theory]
    [InlineData("00:0C:29:12:34:56", "VMware")]          // VMware virtual NIC
    [InlineData("00-C0-B7-60-20-3F", "American Power")]  // APC UPS card
    public void LooksUpMakers(string mac, string expected)
    {
        var info = Db.Lookup(mac);
        Assert.NotNull(info);
        Assert.Contains(expected, info!.Vendor, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("52:54:00:12:34:56", "QEMU")]     // KVM, Proxmox and libvirt guests
    [InlineData("B0:C4:20:00:00:01", "Bochs")]
    public void NamesVirtualNicsNoRegistryLists(string mac, string expected)
    {
        var info = Db.Lookup(mac);
        Assert.NotNull(info);
        Assert.Contains(expected, info!.Vendor);
        Assert.Equal(DeviceType.VirtualMachine, info.Type);
    }

    [Fact]
    public void QemuMacIsNotCalledRandomized()
    {
        // 52:54:00 has the locally administered bit set, like a phone's private address, but a maker matches it.
        Assert.True(MacAddress.TryParse("52:54:00:12:34:56", out var mac));
        Assert.True(MacAddress.IsLocallyAdministered(mac));
        Assert.NotNull(Db.Lookup(mac));
    }

    [Fact]
    public void BlocksIeeeListsMoreThanOnceKeepEveryOwner()
    {
        var info = Db.Lookup("08:00:30:00:00:01");   // Network Research Corp, CERN and RMIT
        Assert.NotNull(info);
        Assert.Contains(" / ", info!.Vendor);
        Assert.Contains("CERN", info.Vendor, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CiscoPrefix()
    {
        var info = Db.Lookup("00:00:0C:9F:F0:01");
        Assert.NotNull(info);
        Assert.Contains("Cisco", info!.Vendor, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(24, info.PrefixBits);
    }

    [Fact]
    public void LongestPrefixWins()
    {
        // Find any 36-bit block and check that a MAC inside it resolves to that block, not the /24 around it.
        var hit = Db.Search("a", 100_000).FirstOrDefault(x => x.Info.PrefixBits == 36);
        Assert.NotNull(hit.Info);
        var hex = new string(hit.Prefix.Split('/')[0].Where(char.IsAsciiHexDigit).ToArray());
        ulong mac = Convert.ToUInt64(hex.PadRight(12, '0'), 16) | 0x5;
        var info = Db.Lookup(mac);
        Assert.Equal(36, info!.PrefixBits);
        Assert.Equal(hit.Info.Vendor, info.Vendor);
    }

    [Fact]
    public void PrefixLookupAcceptsPartialAddresses()
    {
        Assert.Equal(Db.Lookup("00:0C:29:00:00:00")?.Vendor, Db.LookupPrefix("00:0C:29")?.Vendor);
        Assert.Null(Db.LookupPrefix("00:0C"));
    }

    [Fact]
    public void FormatsPrefixes()
    {
        Assert.Equal("00:0C:29", OuiDatabase.FormatPrefix(0x000C29, 24));
        Assert.Equal("70:B3:D5:0/28", OuiDatabase.FormatPrefix(0x70B3D50, 28));
    }

    [Fact]
    public void BuilderOutputReadsBack()
    {
        var csv = "Registry,Assignment,Organization Name,Organization Address\n" +
                  "MA-L,AABBCC,\"HIKVISION DIGITAL TECHNOLOGY CO.,LTD.\",\"No.555 Qianmo Road Hangzhou Zhejiang 310052 CN\"\n"; // quoted, as IEEE writes it
        var built = OuiBuilder.Build(new Dictionary<string, byte[]> { ["IEEE MA-L"] = Encoding.UTF8.GetBytes(csv) },
                                     new DateTime(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc));
        Assert.Equal(1 + 4, built.Entries);   // plus the four built-in virtual NIC prefixes
        var db = OuiDatabase.Load(built.Data);
        var info = db.Lookup("AA:BB:CC:01:02:03");
        Assert.NotNull(info);
        Assert.Equal("China", info!.Country);
        Assert.Equal(DeviceType.SecurityCamera, info.Type);
        Assert.Equal(new DateTime(2026, 12, 22, 0, 0, 0, DateTimeKind.Utc), db.BuiltUtc);
    }

    [Fact]
    public void RejectsOtherFiles() =>
        Assert.ThrowsAny<Exception>(() => OuiDatabase.Load(Encoding.UTF8.GetBytes("not a database")));
}

public class MacAddressTests
{
    [Theory]
    [InlineData("00:0c:29:12:34:56")]
    [InlineData("00-0C-29-12-34-56")]
    [InlineData("000c.2912.3456")]
    [InlineData("000C29123456")]
    public void ParsesEveryCommonForm(string text)
    {
        Assert.True(MacAddress.TryParse(text, out var mac));
        Assert.Equal(0x000C29123456UL, mac);
        Assert.Equal("00:0C:29:12:34:56", MacAddress.Format(mac));
        Assert.Equal("00-0C-29-12-34-56", MacAddress.Format(mac, "-"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("00:0C:29:12:34")]
    [InlineData(null)]
    public void RejectsBadText(string? text) => Assert.False(MacAddress.TryParse(text, out _));

    [Fact]
    public void Flags()
    {
        Assert.True(MacAddress.IsLocallyAdministered(0x020000000001));   // randomized phone address
        Assert.False(MacAddress.IsLocallyAdministered(0x000C29123456));
        Assert.True(MacAddress.IsMulticast(0x01005E000001));
        Assert.False(MacAddress.IsUsable(0));
        Assert.False(MacAddress.IsUsable(0xFFFFFFFFFFFF));
        Assert.True(MacAddress.IsUsable(0x000C29123456));
        Assert.Equal(0x000C29123456UL, MacAddress.FromBytes(MacAddress.ToBytes(0x000C29123456)));
    }
}

public class VendorRulesTests
{
    [Theory]
    [InlineData("Hangzhou Hikvision Digital Technology Co.,Ltd.", DeviceType.SecurityCamera)]
    [InlineData("American Power Conversion Corp", DeviceType.Ups)]
    [InlineData("Polycom", DeviceType.IpPhone)]
    public void KnownMakersGetTheirDeviceType(string vendor, DeviceType expected) =>
        Assert.Equal(expected, VendorRules.Classify(vendor).Type);

    [Fact]
    public void UnknownMakerHasNoType() => Assert.Equal(DeviceType.Unknown, VendorRules.Classify("Zzyzx Widgets LLC").Type);
}
