using System.Net;
using System.Net.Sockets;

namespace DOrlos.Network;

/// <summary>IPv4 helpers. Addresses are held as host-order uints so ranges can be compared and counted.</summary>
public static class IpUtil
{
    public static uint ToUInt(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) throw new ArgumentException("IPv4 only", nameof(ip));
        var b = ip.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    public static IPAddress ToIp(uint v) => new(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });

    public static string ToText(uint v) => $"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}";

    public static bool TryParse(string s, out uint value)
    {
        value = 0;
        var parts = s.Trim().Split('.');
        if (parts.Length != 4) return false;
        foreach (var p in parts)
        {
            if (p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit)) return false;
            int n = int.Parse(p);
            if (n > 255) return false;
            value = value << 8 | (uint)n;
        }
        return true;
    }

    public static uint MaskFromPrefix(int prefix) => prefix <= 0 ? 0u : prefix >= 32 ? uint.MaxValue : uint.MaxValue << (32 - prefix);

    public static int PrefixFromMask(uint mask)
    {
        int n = 0;
        while (n < 32 && (mask & (0x80000000u >> n)) != 0) n++;
        return MaskFromPrefix(n) == mask ? n : -1; // -1: not a contiguous mask
    }

    /// <summary>Network byte order (as Win32 APIs such as SendARP expect).</summary>
    public static uint ToNetworkOrder(uint v) => (uint)IPAddress.HostToNetworkOrder((int)v);

    public static bool IsPrivate(uint v) =>
        (v >> 24) == 10 || (v >> 20) == (172u << 4 | 1) || (v >> 16) == (192u << 8 | 168) || (v >> 16) == (169u << 8 | 254) || (v >> 22) == (100u << 2 | 1);

    /// <summary>Reverse-lookup name, e.g. 4.3.2.1.in-addr.arpa</summary>
    public static string ReverseName(uint v) => $"{v & 255}.{(v >> 8) & 255}.{(v >> 16) & 255}.{v >> 24}.in-addr.arpa";
}
