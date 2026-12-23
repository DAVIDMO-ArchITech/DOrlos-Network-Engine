using DOrlos.Network;
using Xunit;

namespace DOrlos.Network.Tests;

/// <summary>The counts the apps quote (reports, About): makers in the MAC database, makers and families in the device catalog.</summary>
public class DatabaseCountsTests
{
    [Fact]
    public void MacDatabase_HasFewerMakersThanBlocks()
    {
        var db = OuiDatabase.Shared;
        Assert.True(db.MakerCount > 1000);
        Assert.True(db.MakerCount < db.Count);
    }

    [Fact]
    public void DeviceCatalog_CountsMakersAndFamilies()
    {
        var db = DeviceDatabase.Shared;
        Assert.True(db.BrandCount > 50);
        Assert.True(db.FamilyCount >= db.BrandCount);
        Assert.True(db.ModelCount > db.FamilyCount);
    }
}
