using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace DOrlos.Network;

/// <summary>A network this PC is directly connected to.</summary>
public sealed record LocalNetwork(string AdapterName, string Description, uint Address, int Prefix, uint Gateway, ulong Mac, bool IsVirtual, bool IsWireless, long Speed, int InterfaceIndex)
{
    public uint Network => Address & IpUtil.MaskFromPrefix(Prefix);
    public uint Broadcast => Network | ~IpUtil.MaskFromPrefix(Prefix);
    public string Cidr => $"{IpUtil.ToText(Network)}/{Prefix}";
    public bool Contains(uint ip) => (ip & IpUtil.MaskFromPrefix(Prefix)) == Network;
    public string Display => $"{Cidr}  ·  {AdapterName}" + (IsVirtual ? "  (virtual)" : "");
}

/// <summary>What kind of network adapter.</summary>
public enum AdapterKind { Wired, WiFi, Virtual }

public static class LocalNetworks
{
    private static readonly string[] VirtualHints = ["Hyper-V", "vEthernet", "VirtualBox", "VMware", "WSL", "Loopback", "TAP-", "Wintun", "WireGuard", "ZeroTier", "Tailscale", "Npcap", "Docker", "VPN"];

    public static List<LocalNetwork> Get()
    {
        var list = new List<LocalNetwork>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); } catch { continue; }
            var gw = props.GatewayAddresses.Select(g => g.Address).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(System.Net.IPAddress.Any));
            ulong mac = 0;
            try { var b = nic.GetPhysicalAddress().GetAddressBytes(); if (b.Length == 6) mac = MacAddress.FromBytes(b); } catch { }
            int ifIndex = 0;
            try { ifIndex = props.GetIPv4Properties()?.Index ?? 0; } catch { }
            bool isVirtual = VirtualHints.Any(h => nic.Name.Contains(h, StringComparison.OrdinalIgnoreCase) || nic.Description.Contains(h, StringComparison.OrdinalIgnoreCase));
            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                uint ip = IpUtil.ToUInt(ua.Address);
                if ((ip >> 16) == (169u << 8 | 254)) continue; // APIPA: no DHCP, nothing to scan
                int prefix = ua.PrefixLength is > 0 and <= 32 ? ua.PrefixLength : 24;
                list.Add(new LocalNetwork(nic.Name, nic.Description, ip, prefix, gw == null ? 0 : IpUtil.ToUInt(gw), mac, isVirtual,
                                          nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211, nic.Speed, ifIndex));
            }
        }
        // Real adapters with a gateway first: that's almost always the network people want.
        return list.OrderBy(n => n.IsVirtual).ThenByDescending(n => n.Gateway != 0).ThenBy(n => n.AdapterName).ToList();
    }

    /// <summary>The adapter carrying this PC's default route (the one Windows uses to reach the internet), or null.
    /// Asks Windows' routing table only; nothing is sent.</summary>
    public static LocalNetwork? DefaultRoute(IReadOnlyList<LocalNetwork> networks)
    {
        int index = 0;
        if (OperatingSystem.IsWindows())
            try { if (GetBestInterface(0x08080808, out uint i) == 0) index = (int)i; } catch (DllNotFoundException) { } catch (EntryPointNotFoundException) { }
        return networks.FirstOrDefault(n => index != 0 && n.InterfaceIndex == index)
            ?? networks.FirstOrDefault(n => !n.IsVirtual && n.Gateway != 0)
            ?? networks.FirstOrDefault();
    }

    [System.Runtime.InteropServices.DllImport("iphlpapi.dll")]
    private static extern int GetBestInterface(uint destAddr, out uint bestIfIndex);

    /// <summary>Wired, Wi-Fi or virtual (Hyper-V, VPN, WSL…).</summary>
    public static AdapterKind Kind(LocalNetwork n) => n.IsVirtual ? AdapterKind.Virtual : n.IsWireless ? AdapterKind.WiFi : AdapterKind.Wired;

    /// <summary>A Segoe Fluent Icons glyph for the kind of adapter: a wired PC, Wi-Fi waves, or a cloud for virtual.</summary>
    public static string Glyph(AdapterKind kind) => kind switch { AdapterKind.WiFi => "\uE701", AdapterKind.Virtual => "\uE753", _ => "\uE839" };

    /// <summary>
    /// A short name for an adapter: its own name when that's short ("Ethernet", "Wi-Fi"), otherwise "Interface Wired",
    /// "Interface WiFi" or "Interface Virtual", numbered when more than one adapter of that kind needs shortening.
    /// </summary>
    public static string ShortName(LocalNetwork n, IReadOnlyList<LocalNetwork> all, int maxLength = 16)
    {
        if (n.AdapterName.Length <= maxLength) return n.AdapterName;
        var kind = Kind(n);
        string label = kind switch { AdapterKind.WiFi => "Interface WiFi", AdapterKind.Virtual => "Interface Virtual", _ => "Interface Wired" };
        var same = all.Where(a => Kind(a) == kind && a.AdapterName.Length > maxLength).Select(a => a.AdapterName).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        return same.Count > 1 ? $"{label} {same.FindIndex(x => x.Equals(n.AdapterName, StringComparison.OrdinalIgnoreCase)) + 1}" : label;
    }

    /// <summary>Suggested scan text for an adapter. Very large subnets are trimmed to the /24 around this PC.</summary>
    public static string SuggestedTarget(LocalNetwork n) =>
        n.Prefix >= 20 ? n.Cidr : $"{IpUtil.ToText(n.Address & 0xFFFFFF00)}/24";
}
