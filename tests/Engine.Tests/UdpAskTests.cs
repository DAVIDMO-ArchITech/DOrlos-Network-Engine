using System.Net;
using System.Net.Sockets;

namespace DOrlos.Network.Tests;

public class UdpAskTests
{
    // Answers "pong" to every packet but the first ones it is told to drop.
    private static async Task Responder(UdpClient server, int drop, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                var r = await server.ReceiveAsync(ct);
                if (drop-- > 0) continue;
                await server.SendAsync("pong"u8.ToArray(), r.RemoteEndPoint, ct);
            }
        }
        catch (OperationCanceledException) { }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task Answers_within_the_timeout_even_if_the_first_packet_is_lost(int drop)
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var cts = new CancellationTokenSource();
        var responder = Responder(server, drop, cts.Token);
        using var client = new UdpClient(AddressFamily.InterNetwork);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var got = await UdpAsk.AskAsync(client, "ping"u8.ToArray(), (IPEndPoint)server.Client.LocalEndPoint!, 1000,
            r => System.Text.Encoding.ASCII.GetString(r.Buffer), CancellationToken.None);
        Assert.Equal("pong", got);
        Assert.True(sw.ElapsedMilliseconds < 1000);
        cts.Cancel(); await responder;
    }

    [Fact]
    public async Task Silence_gives_null_after_the_timeout()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var client = new UdpClient(AddressFamily.InterNetwork);
        var got = await UdpAsk.AskAsync(client, "ping"u8.ToArray(), (IPEndPoint)server.Client.LocalEndPoint!, 300, r => "x", CancellationToken.None);
        Assert.Null(got);
    }
}
