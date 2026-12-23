using System.Runtime.InteropServices;

namespace DOrlos.Network;

/// <summary>
/// ARP finds devices on the local network even when they ignore ping (phones, firewalled PCs, many IoT devices),
/// and gives their MAC address. It only works for addresses on a network this PC is directly attached to.
/// </summary>
public static partial class Arp
{
    [LibraryImport("iphlpapi.dll")]
    private static unsafe partial int SendARP(uint destIp, uint srcIp, byte* mac, ref uint len);

    [LibraryImport("iphlpapi.dll")]
    private static partial int GetIpNetTable(nint table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order);

    [LibraryImport("iphlpapi.dll")]
    private static unsafe partial int GetIpNetEntry2(byte* row);

    public enum NeighborState { Unreachable = 0, Incomplete = 1, Probe = 2, Delay = 3, Stale = 4, Reachable = 5, Permanent = 6, Missing = -1 }

    /// <summary>
    /// Reads Windows' neighbor (ARP) table entry for one address without sending anything. After we ping an
    /// address on the local network, Windows has already ARPed it: a device that ignores ping still shows up here
    /// as Reachable with its MAC. This is what makes discovery fast: no waiting on a blocking ARP call per address.
    /// </summary>
    public static unsafe (NeighborState State, ulong? Mac) GetNeighbor(uint ip, int interfaceIndex)
    {
        // MIB_IPNET_ROW2 (88 bytes): SOCKADDR_INET Address @0, ULONG InterfaceIndex @28, NET_LUID @32,
        // UCHAR PhysicalAddress[32] @40, ULONG PhysicalAddressLength @72, NL_NEIGHBOR_STATE State @76
        byte* row = stackalloc byte[88];
        new Span<byte>(row, 88).Clear();
        *(ushort*)row = 2; // AF_INET
        *(uint*)(row + 4) = IpUtil.ToNetworkOrder(ip);
        *(uint*)(row + 28) = (uint)interfaceIndex;
        if (GetIpNetEntry2(row) != 0) return (NeighborState.Missing, null);
        var state = (NeighborState)(*(int*)(row + 76));
        uint len = *(uint*)(row + 72);
        ulong? mac = null;
        if (len == 6)
        {
            ulong m = MacAddress.FromBytes(new ReadOnlySpan<byte>(row + 40, 6));
            if (MacAddress.IsUsable(m)) mac = m;
        }
        return (state, mac);
    }

    /// <summary>Asks the device for its MAC. Blocks for up to ~1–3 s when nobody answers, so call it off the UI thread.</summary>
    public static unsafe ulong? Resolve(uint ip, uint source = 0)
    {
        byte* mac = stackalloc byte[8];
        uint len = 8;
        int rc = SendARP(IpUtil.ToNetworkOrder(ip), source == 0 ? 0 : IpUtil.ToNetworkOrder(source), mac, ref len);
        if (rc != 0 || len < 6) return null;
        ulong v = MacAddress.FromBytes(new ReadOnlySpan<byte>(mac, 6));
        return MacAddress.IsUsable(v) ? v : null;
    }

    public static Task<ulong?> ResolveAsync(uint ip, CancellationToken ct, uint source = 0) =>
        Task.Factory.StartNew(() => Resolve(ip, source), ct, TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);

    /// <summary>The Windows ARP cache (IP → MAC). Read once at scan start to fill MACs instantly.</summary>
    public static Dictionary<uint, ulong> ReadCache()
    {
        var result = new Dictionary<uint, ulong>();
        int size = 0;
        GetIpNetTable(0, ref size, false);
        if (size <= 0) return result;
        nint buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetIpNetTable(buf, ref size, false) != 0) return result;
            int n = Marshal.ReadInt32(buf);
            // MIB_IPNETROW: DWORD index, DWORD physLen, BYTE phys[8], DWORD addr, DWORD type  (24 bytes)
            for (int i = 0; i < n; i++)
            {
                nint row = buf + 4 + i * 24;
                int physLen = Marshal.ReadInt32(row, 4);
                int type = Marshal.ReadInt32(row, 20);
                if (physLen != 6 || type == 2 /* invalid */) continue;
                var mac = new byte[6];
                Marshal.Copy(row + 8, mac, 0, 6);
                uint addrNet = (uint)Marshal.ReadInt32(row, 16);
                uint ip = IpUtil.ToNetworkOrder(addrNet); // swap back to host order
                ulong m = MacAddress.FromBytes(mac);
                if (MacAddress.IsUsable(m)) result[ip] = m;
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return result;
    }
}
