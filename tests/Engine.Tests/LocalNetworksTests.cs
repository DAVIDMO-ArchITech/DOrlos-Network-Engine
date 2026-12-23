using DOrlos.Network;
using Xunit;

namespace DOrlos.Network.Tests;

/// <summary>Adapter kinds, icons and short names, used to name scan plan tabs.</summary>
public class LocalNetworksTests
{
    private static LocalNetwork N(string name, bool isVirtual = false, bool wifi = false, uint gateway = 0, int index = 1) =>
        new(name, name, 0x0A000005, 24, gateway, 0, isVirtual, wifi, 0, index);

    [Fact]
    public void Kind_And_Glyph()
    {
        Assert.Equal(AdapterKind.Wired, LocalNetworks.Kind(N("Ethernet")));
        Assert.Equal(AdapterKind.WiFi, LocalNetworks.Kind(N("Wi-Fi", wifi: true)));
        Assert.Equal(AdapterKind.Virtual, LocalNetworks.Kind(N("vEthernet (WSL)", isVirtual: true, wifi: true)));
        Assert.Equal(3, new[] { AdapterKind.Wired, AdapterKind.WiFi, AdapterKind.Virtual }.Select(LocalNetworks.Glyph).Distinct().Count());
    }

    [Fact]
    public void ShortName_KeepsShortNames_AndNumbersOnlyTheShortened()
    {
        var all = new List<LocalNetwork>
        {
            N("Ethernet"), N("Realtek PCIe 2.5GbE Family Controller"), N("Wi-Fi", wifi: true),
            N("Intel(R) Wi-Fi 7 BE200 320MHz", wifi: true), N("Intel(R) Wi-Fi 6E AX211 160MHz", wifi: true),
            N("vEthernet (Default Switch)", isVirtual: true),
        };
        Assert.Equal(["Ethernet", "Interface Wired", "Wi-Fi", "Interface WiFi 2", "Interface WiFi 1", "Interface Virtual"],
            all.Select(n => LocalNetworks.ShortName(n, all)));
    }

    [Fact]
    public void DefaultRoute_FallsBackToARealAdapterWithAGateway()
    {
        var all = new List<LocalNetwork> { N("vEthernet", isVirtual: true, gateway: 1, index: -5), N("Ethernet", index: -6), N("Wi-Fi", wifi: true, gateway: 0x0A000001, index: -7) };
        Assert.Equal("Wi-Fi", LocalNetworks.DefaultRoute(all)!.AdapterName);
        Assert.Null(LocalNetworks.DefaultRoute([]));
    }
}
