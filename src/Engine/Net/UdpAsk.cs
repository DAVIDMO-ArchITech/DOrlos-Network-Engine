using System.Net;
using System.Net.Sockets;

namespace DOrlos.Network;

/// <summary>
/// One question over UDP. UDP can lose a packet, which would make a device look as if it doesn't answer: when nothing
/// has come back halfway through the timeout, the question is sent once more. The total wait stays the timeout.
/// </summary>
public static class UdpAsk
{
    /// <summary>
    /// Sends <paramref name="packet"/> to <paramref name="to"/> and returns the first reply <paramref name="read"/> makes
    /// something of (it returns null for replies that aren't the answer), or null when the time runs out.
    /// </summary>
    public static async Task<T?> AskAsync<T>(UdpClient udp, byte[] packet, IPEndPoint to, int timeoutMs, Func<UdpReceiveResult, T?> read, CancellationToken ct)
        where T : class
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            await udp.SendAsync(packet, to, cts.Token);
            Task? resend = Task.Delay(Math.Max(1, timeoutMs / 2), cts.Token);
            var receive = udp.ReceiveAsync(cts.Token).AsTask();
            while (true)
            {
                if (resend != null && await Task.WhenAny(receive, resend) == resend)
                {
                    resend = null;
                    await udp.SendAsync(packet, to, cts.Token);
                    continue;
                }
                if (read(await receive) is { } answer) return answer;
                receive = udp.ReceiveAsync(cts.Token).AsTask();
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (SocketException) { return null; }
    }
}
