namespace DOrlos.Network.Tests;

public class PrinterMibTests
{
    [Fact]
    public Task ReadsModelSerialPagesAndSupplies() => FakeSnmpAgent.Run(new Dictionary<string, string>
    {
        ["1.3.6.1.2.1.25.3.2.1.3.1"] = "Brother HL-L8260CDW series",
        ["1.3.6.1.2.1.25.3.5.1.1.1"] = "#3",
        ["1.3.6.1.2.1.43.5.1.1.17.1"] = "E12345A6N789012",
        ["1.3.6.1.2.1.43.10.2.1.4.1.1"] = "#18342",
        ["1.3.6.1.2.1.43.11.1.1.6.1.1"] = "Black Toner Cartridge",
        ["1.3.6.1.2.1.43.11.1.1.6.1.2"] = "Waste Toner Box",
        ["1.3.6.1.2.1.43.11.1.1.8.1.1"] = "#3000",
        ["1.3.6.1.2.1.43.11.1.1.8.1.2"] = "#-2",
        ["1.3.6.1.2.1.43.11.1.1.9.1.1"] = "#750",
        ["1.3.6.1.2.1.43.11.1.1.9.1.2"] = "#-3",
        ["1.3.6.1.2.1.43.12.1.1.4.1.1"] = "next table",
    }, async (ip, port) =>
    {
        var p = await PrinterMib.ReadAsync(ip, SnmpCredential.V2c("public"), 1500, CancellationToken.None, port);
        Assert.NotNull(p);
        Assert.Equal("Brother HL-L8260CDW series", p!.Model);
        Assert.Equal("E12345A6N789012", p.Serial);
        Assert.Equal(18342, p.PageCount);
        Assert.Equal("idle", p.Status);
        Assert.Equal("Black Toner Cartridge: 25%, Waste Toner Box: some left", p.SuppliesText);
    });

    [Fact]
    public Task NotAPrinter_ReturnsNull() => FakeSnmpAgent.Run(new Dictionary<string, string>
    {
        ["1.3.6.1.2.1.1.1.0"] = "Linux router",
    }, async (ip, port) => Assert.Null(await PrinterMib.ReadAsync(ip, SnmpCredential.V2c("public"), 800, CancellationToken.None, port)));

    [Fact]
    public void SysDescrNamesTheFamily()
    {
        var id = DeviceDatabase.Shared.Identify("1.3.6.1.4.1.367.1.1", "SAVIN MP C3004 1.04 / SAVIN Network Printer C model");
        Assert.Equal(DeviceType.Printer, id!.Type);
        var brother = DeviceDatabase.Shared.Identify("1.3.6.1.4.1.2435.2.3.9.1", "Brother NC-8700w, Firmware Ver.ZL");
        Assert.Equal(SnmpMatch.Family, brother!.Match);
        Assert.Equal(DeviceType.Printer, brother.Type);
        var samsung = DeviceDatabase.Shared.Identify("1.3.6.1.4.1.236.11.5.1", null);
        Assert.Equal(DeviceType.Printer, samsung!.Type);
    }
}
