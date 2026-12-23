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

    /// <summary>Suggested scan text for an adapter. Very large subnets are trimmed to the /24 around this PC.</summary>
    public static string SuggestedTarget(LocalNetwork n) =>
        n.Prefix >= 20 ? n.Cidr : $"{IpUtil.ToText(n.Address & 0xFFFFFF00)}/24";
}
