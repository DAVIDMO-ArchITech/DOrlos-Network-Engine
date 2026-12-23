using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;

namespace DOrlos.Network;

/// <summary>One entry in Windows' neighbor table: an IPv4 (ARP) or IPv6 (neighbor discovery) address with its MAC.</summary>
public sealed record NeighborEntry(int InterfaceIndex, IPAddress Address, ulong? Mac, Arp.NeighborState State, bool IsRouter)
{
    public bool IsIPv6 => Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
}

/// <summary>
/// Windows' neighbor table (what <c>arp -a</c> and <c>Get-NetNeighbor</c> show), IPv4 and IPv6, on every adapter.
/// Reading it sends nothing on the network: it lists devices this PC has recently talked to.
/// </summary>
public static partial class NeighborTable
{
    [LibraryImport("iphlpapi.dll")]
    private static partial int GetIpNetTable2(ushort family, out nint table);

    [LibraryImport("iphlpapi.dll")]
    private static partial void FreeMibTable(nint memory);

    private const ushort AF_UNSPEC = 0, AF_INET = 2, AF_INET6 = 23;
    private const int RowSize = 88; // MIB_IPNET_ROW2

    /// <summary>Every neighbor with a usable MAC (no broadcast or multicast entries). Empty on other systems.</summary>
    public static unsafe List<NeighborEntry> Read()
    {
        var result = new List<NeighborEntry>();
        if (!OperatingSystem.IsWindows() || GetIpNetTable2(AF_UNSPEC, out var table) != 0) return result;
        try
        {
            byte* p = (byte*)table;
            uint count = *(uint*)p;
            byte* rows = p + 8; // ULONG NumEntries, padded to the rows' 8-byte alignment
            for (int i = 0; i < count; i++)
            {
                byte* row = rows + i * RowSize;
                ushort family = *(ushort*)row;
                IPAddress ip;
                if (family == AF_INET) ip = new IPAddress(new ReadOnlySpan<byte>(row + 4, 4));
                else if (family == AF_INET6) ip = new IPAddress(new ReadOnlySpan<byte>(row + 8, 16), *(uint*)(row + 24));
                else continue;
                int index = *(int*)(row + 28);
                uint len = *(uint*)(row + 72);
                var state = (Arp.NeighborState)(*(int*)(row + 76));
                bool router = (row[80] & 1) != 0;
                ulong? mac = null;
                if (len == 6)
                {
                    ulong m = MacAddress.FromBytes(new ReadOnlySpan<byte>(row + 40, 6));
                    if (MacAddress.IsUsable(m)) mac = m;
                }
                if (mac is null || state == Arp.NeighborState.Unreachable) continue;
                result.Add(new NeighborEntry(index, ip, mac, state, router));
            }
        }
        finally { FreeMibTable(table); }
        return result;
    }
}

public static partial class Arp
{
    /// <summary>
    /// Mass ARP: asks every address for its MAC, <paramref name="parallel"/> at a time. Finds devices that ignore ping.
    /// Only addresses on a network this PC is attached to can answer. Each silent address costs a worker ~1–3 s,
    /// so a /24 takes a few seconds with the default 64 workers. <paramref name="found"/> is called as answers arrive
    /// (from worker threads).
    /// </summary>
    public static Task<Dictionary<uint, ulong>> SweepAsync(IReadOnlyCollection<uint> addresses, Func<uint, uint>? sourceFor = null,
        int parallel = 64, Action<uint, ulong>? found = null, IProgress<int>? progress = null, CancellationToken ct = default)
    {
        var queue = new ConcurrentQueue<uint>(addresses);
        var results = new ConcurrentDictionary<uint, ulong>();
        int done = 0;
        int workers = Math.Clamp(parallel, 1, Math.Max(1, addresses.Count));
        // SendARP blocks its thread, so use dedicated threads rather than starving the thread pool.
        var tasks = Enumerable.Range(0, workers).Select(_ => Task.Factory.StartNew(() =>
        {
            while (!ct.IsCancellationRequested && queue.TryDequeue(out var ip))
            {
                var mac = Resolve(ip, sourceFor?.Invoke(ip) ?? 0);
                if (mac is ulong m && results.TryAdd(ip, m)) found?.Invoke(ip, m);
                progress?.Report(Interlocked.Increment(ref done));
            }
        }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();
        return Task.WhenAll(tasks).ContinueWith(_ => new Dictionary<uint, ulong>(results), CancellationToken.None,
            TaskContinuationOptions.None, TaskScheduler.Default);
    }
}
