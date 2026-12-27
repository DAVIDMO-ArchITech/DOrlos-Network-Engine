using System.Net;
using System.Net.Sockets;
using System.Text;

namespace DOrlos.Network.Tests;

public class SnmpClientTests
{
    // RFC 3414 appendix A.3: password "maplesyrup", engine ID 00..02.
    private static readonly byte[] Engine = Convert.FromHexString("000000000000000000000002");

    [Fact]
    public void Md5_key_matches_rfc3414()
    {
        var ku = SnmpClient.PasswordToKey("maplesyrup", SnmpAuth.Md5);
        Assert.Equal("9FAF3283884E92834EBC9847D8EDD963", Convert.ToHexString(ku));
        Assert.Equal("526F5EED9FCCE26F8964C2930787D82B", Convert.ToHexString(SnmpClient.Localize(ku, Engine, SnmpAuth.Md5)));
    }

    [Fact]
    public void Sha1_key_matches_rfc3414()
    {
        var ku = SnmpClient.PasswordToKey("maplesyrup", SnmpAuth.Sha1);
        Assert.Equal("9FB5CC0381497B3793528939FF788D5D79145211", Convert.ToHexString(ku));
        Assert.Equal("6695FEBC9288E36282235FC7151F128497B38F3F", Convert.ToHexString(SnmpClient.Localize(ku, Engine, SnmpAuth.Sha1)));
    }

    [Theory]
    [InlineData("1.3.6.1.2", "1.3.6.1.10", -1)]
    [InlineData("1.3.6.1.2.1", "1.3.6.1.2", 1)]
    [InlineData("1.3.6.1", "1.3.6.1", 0)]
    public void Oids_compare_numerically(string a, string b, int sign) => Assert.Equal(sign, Math.Sign(SnmpClient.OidCompare(a, b)));

    [Fact]
    public void Credentials_never_show_secrets()
    {
        var c = SnmpCredential.V3("monitor", SnmpAuth.Sha256, "secret-auth", SnmpPriv.Aes128, "secret-priv");
        Assert.DoesNotContain("secret", c.Describe());
        Assert.DoesNotContain("secret", c.ToString());
        Assert.DoesNotContain("private-community", SnmpCredential.V2c("private-community").Describe());
    }

    private static readonly SortedDictionary<string, string> Mib = new(Comparer<string>.Create(SnmpClient.OidCompare))
    {
        ["1.3.6.1.2.1.1.1.0"] = "Test switch",
        ["1.3.6.1.2.1.1.5.0"] = "sw-01",
        ["1.3.6.1.2.1.17.4.3.1.2.0.17.34.51.68.85"] = "#3",
        ["1.3.6.1.2.1.17.4.3.1.2.0.17.34.51.68.86"] = "#3",
        ["1.3.6.1.2.1.17.4.3.1.2.0.17.34.51.68.87"] = "#7",
        ["1.3.6.1.2.1.31.1.1.1.1.3"] = "Gi1/0/3",
    };

    private static Task WithAgent(Func<uint, int, Task> test) => FakeSnmpAgent.Run(Mib, test);

    [Fact]
    public Task Lost_packet_is_sent_again_within_the_timeout() => FakeSnmpAgent.Run(Mib, async (ip, port) =>
    {
        using var c = new SnmpClient(ip, SnmpCredential.V2c("public"), 1000, port);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var v = await c.GetAsync(["1.3.6.1.2.1.1.5.0"], CancellationToken.None);
        Assert.NotNull(v);
        Assert.Equal("sw-01", v[0].AsText());
        Assert.True(sw.ElapsedMilliseconds < 1000, "the resend must not add to the timeout");
    }, dropFirst: 1);

    [Fact]
    public Task Late_reply_to_another_request_is_skipped() => FakeSnmpAgent.Run(Mib, async (ip, port) =>
    {
        using var c = new SnmpClient(ip, SnmpCredential.V2c("public"), 2000, port);
        var v = await c.GetAsync(["1.3.6.1.2.1.1.5.0"], CancellationToken.None);
        Assert.NotNull(v);
        Assert.Equal("sw-01", v[0].AsText());
    }, staleFirst: true);

    [Fact]
    public Task Get_reads_values() => WithAgent(async (ip, port) =>
    {
        using var c = new SnmpClient(ip, SnmpCredential.V2c("public"), 2000, port);
        var v = await c.GetAsync(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.1.0"], CancellationToken.None);
        Assert.NotNull(v);
        Assert.Equal("sw-01", v[0].AsText());
        Assert.Equal("Test switch", v[1].AsText());
    });

    [Fact]
    public Task Walk_reads_a_whole_table_and_stops_at_its_end() => WithAgent(async (ip, port) =>
    {
        using var c = new SnmpClient(ip, SnmpCredential.V2c("public"), 2000, port);
        var rows = await c.WalkAsync("1.3.6.1.2.1.17.4.3.1.2", CancellationToken.None);
        Assert.NotNull(rows);
        Assert.Equal(3, rows.Count);
        Assert.Equal([3L, 3L, 7L], rows.Select(r => r.AsLong()));
    });

    [Fact]
    public Task Wrong_community_gets_no_answer() => WithAgent(async (ip, port) =>
    {
        using var c = new SnmpClient(ip, SnmpCredential.V2c("wrong"), 400, port);
        Assert.Null(await c.GetAsync(["1.3.6.1.2.1.1.5.0"], CancellationToken.None));
    });
}
