using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace DOrlos.Network;

/// <summary>One network adapter, as <c>ipconfig /all</c> shows it.</summary>
public sealed record AdapterInfo(
    string Name, string Description, NetworkInterfaceType Kind, int Index, long SpeedBitsPerSecond, ulong Mac,
    IReadOnlyList<string> Addresses, IReadOnlyList<IPAddress> Gateways, IReadOnlyList<IPAddress> DnsServers,
    IReadOnlyList<IPAddress> DhcpServers, string DnsSuffix)
{
    public bool IsWireless => Kind == NetworkInterfaceType.Wireless80211;
    public string KindText => Kind switch
    {
        NetworkInterfaceType.Wireless80211 => "Wi-Fi",
        NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT => "Wired",
        NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel => "VPN / tunnel",
        NetworkInterfaceType.Wwanpp or NetworkInterfaceType.Wwanpp2 => "Cellular",
        _ => Kind.ToString(),
    };
    public string SpeedText => SpeedBitsPerSecond <= 0 ? "" : SpeedBitsPerSecond >= 1_000_000_000 ? $"{SpeedBitsPerSecond / 1e9:0.#} Gb/s" : $"{SpeedBitsPerSecond / 1e6:0} Mb/s";
}

/// <summary>One route: which networks are reached through which gateway (<c>route print</c>).</summary>
public sealed record RouteInfo(IPAddress Destination, int PrefixLength, IPAddress NextHop, int InterfaceIndex, int Metric)
{
    public bool IsDefault => PrefixLength == 0;
    public bool IsOnLink => NextHop.Equals(IPAddress.Any) || NextHop.Equals(IPAddress.IPv6Any);
    public override string ToString() => $"{Destination}/{PrefixLength} via {(IsOnLink ? "this network" : NextHop.ToString())}";
}

/// <summary>
/// What Windows already knows about its networks, read without admin and without sending anything (except the
/// IPv6 all-nodes ping, which asks every IPv6 device on the link to answer once).
/// </summary>
public static partial class WindowsNetInfo
{
    /// <summary>Every adapter that's up (loopback excluded).</summary>
    public static List<AdapterInfo> Adapters()
    {
        var list = new List<AdapterInfo>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            IPInterfaceProperties p;
            try { p = ni.GetIPProperties(); } catch (NetworkInformationException) { continue; }
            int index = -1;
            try { index = p.GetIPv4Properties()?.Index ?? -1; } catch (NetworkInformationException) { }
            if (index < 0) try { index = p.GetIPv6Properties()?.Index ?? -1; } catch (NetworkInformationException) { }
            IReadOnlyList<IPAddress> dhcp = [];
            if (OperatingSystem.IsWindows()) try { dhcp = [.. p.DhcpServerAddresses]; } catch (NetworkInformationException) { }
            var macBytes = ni.GetPhysicalAddress().GetAddressBytes();
            list.Add(new AdapterInfo(ni.Name, ni.Description, ni.NetworkInterfaceType, index, ni.Speed,
                macBytes.Length == 6 ? MacAddress.FromBytes(macBytes) : 0,
                [.. p.UnicastAddresses.Select(u => u.Address.AddressFamily == AddressFamily.InterNetwork ? $"{u.Address}/{u.PrefixLength}" : $"{u.Address}")],
                [.. p.GatewayAddresses.Select(g => g.Address).Where(a => !a.Equals(IPAddress.Any))],
                [.. p.DnsAddresses], dhcp, p.DnsSuffix ?? ""));
        }
        return list;
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial int GetIpForwardTable2(ushort family, out nint table);

    [LibraryImport("iphlpapi.dll")]
    private static partial void FreeMibTable(nint memory);

    /// <summary>The routing table, IPv4 and IPv6 (empty on other systems).</summary>
    public static unsafe List<RouteInfo> Routes()
    {
        var result = new List<RouteInfo>();
        if (!OperatingSystem.IsWindows() || GetIpForwardTable2(0, out var table) != 0) return result;
        try
        {
            // MIB_IPFORWARD_ROW2 (104 bytes): LUID @0, InterfaceIndex @8, DestinationPrefix {SOCKADDR_INET @12, PrefixLength @40},
            // NextHop SOCKADDR_INET @44, ..., Metric @84
            byte* p = (byte*)table;
            uint n = *(uint*)p;
            for (int i = 0; i < n; i++)
            {
                byte* row = p + 8 + i * 104;
                var dest = Sockaddr(row + 12);
                var hop = Sockaddr(row + 44);
                if (dest is null || hop is null) continue;
                result.Add(new RouteInfo(dest, row[40], hop, *(int*)(row + 8), *(int*)(row + 84)));
            }
        }
        finally { FreeMibTable(table); }
        return result;
    }

    private static unsafe IPAddress? Sockaddr(byte* s)
    {
        ushort family = *(ushort*)s;
        if (family == 2) return new IPAddress(new ReadOnlySpan<byte>(s + 4, 4));
        if (family == 23) return new IPAddress(new ReadOnlySpan<byte>(s + 8, 16), *(uint*)(s + 24));
        return null;
    }

    // DNS client cache. DnsGetCacheDataTable is undocumented but has been in dnsapi.dll since Windows 2000 and is
    // what "ipconfig /displaydns" builds on. It lists names; the addresses come from the cache through a normal lookup.
    [StructLayout(LayoutKind.Sequential)]
    private struct DnsCacheEntry { public nint Next; public nint Name; public ushort Type; public ushort DataLength; public uint Flags; }

    [LibraryImport("dnsapi.dll")]
    private static partial int DnsGetCacheDataTable(out nint table);

    [LibraryImport("dnsapi.dll")]
    private static partial void DnsFree(nint data, int freeType);

    /// <summary>Names in Windows' DNS cache (things this PC looked up recently). Empty when unavailable.</summary>
    public static List<string> DnsCacheNames()
    {
        var names = new List<string>();
        if (!OperatingSystem.IsWindows()) return names;
        try
        {
            if (DnsGetCacheDataTable(out var entry) == 0) return names;
            while (entry != 0)
            {
                var e = Marshal.PtrToStructure<DnsCacheEntry>(entry);
                if (e.Name != 0 && Marshal.PtrToStringUni(e.Name) is { Length: > 0 } name) names.Add(name);
                if (e.Name != 0) DnsFree(e.Name, 0);
                var next = e.Next;
                DnsFree(entry, 0);
                entry = next;
            }
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException) { }
        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// IPv4 address → name, from Windows' DNS cache: names this PC already resolved. A local device often has a
    /// forward name here but no reverse (PTR) record, so a scan can still name it.
    /// </summary>
    public static async Task<Dictionary<uint, string>> DnsCacheByAddressAsync(CancellationToken ct)
    {
        var map = new Dictionary<uint, string>();
        var names = DnsCacheNames().Where(n => !n.Contains('_') && !n.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase)).Take(2000).ToList();
        using var gate = new SemaphoreSlim(32);
        await Task.WhenAll(names.Select(async n =>
        {
            await gate.WaitAsync(ct);
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(500);
                foreach (var a in await Dns.GetHostAddressesAsync(n, AddressFamily.InterNetwork, cts.Token))
                    lock (map) map.TryAdd(IpUtil.ToUInt(a), n);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException && !ct.IsCancellationRequested) { }
            finally { gate.Release(); }
        }));
        return map;
    }

    /// <summary>
    /// Pings ff02::1 (every IPv6 device on the link) on each IPv6 adapter, then reads the neighbor table: devices that
    /// answer show up there with their MAC, including ones with no IPv4 address. Returns the IPv6 neighbors.
    /// </summary>
    public static async Task<List<NeighborEntry>> PingAllIPv6NodesAsync(CancellationToken ct)
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || !ni.Supports(NetworkInterfaceComponent.IPv6)) continue;
            int index;
            try { index = ni.GetIPProperties().GetIPv6Properties().Index; } catch (NetworkInformationException) { continue; }
            try { using var ping = new Ping(); await ping.SendPingAsync(IPAddress.Parse($"ff02::1%{index}"), TimeSpan.FromMilliseconds(1000), cancellationToken: ct); }
            catch (PingException) { }
        }
        try { await Task.Delay(800, ct); } catch (OperationCanceledException) { }
        return NeighborTable.Read().Where(n => n.IsIPv6).ToList();
    }
}
