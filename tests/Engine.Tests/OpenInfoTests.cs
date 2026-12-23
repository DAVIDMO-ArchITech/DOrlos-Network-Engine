using DOrlos.Network;
using Xunit;

namespace DOrlos.Network.Tests;

/// <summary>The no-login "about" answers shared by the Scanner and IT.Show (samples follow the makers' documented formats).</summary>
public class OpenInfoTests
{
    [Fact]
    public void Hue_NamesTheBridge()
    {
        var d = OpenInfo.ParseHue("""{"name":"Hue Office","bridgeid":"001788FFFE000000","modelid":"BSB002","swversion":"1962154010","apiversion":"1.62.0"}""");
        Assert.Equal("Hue bridge BSB002", d!.Model);
        Assert.Equal("smart-home", d.Kind);
        Assert.Null(OpenInfo.ParseHue("""{"x":1}"""));
    }

    [Fact]
    public void Shelly_SaysWhenNoLoginIsSet()
    {
        var d = OpenInfo.ParseShelly("""{"name":null,"id":"shellyplus1-a8032ab00001","mac":"A8032AB00001","model":"SNSW-001X16EU","gen":2,"fw_id":"x","ver":"1.0.8","app":"Plus1","auth_en":false}""");
        Assert.Equal("Shelly Plus1 (SNSW-001X16EU)", d!.Model);
        Assert.Contains("no login set", d.Detail);
    }

    [Fact]
    public void Ilo_GivesServerModelAndSerial()
    {
        var d = OpenInfo.ParseIlo("<RIMP><HSI><SPN>ProLiant DL380 Gen10</SPN><SBSN>CZ0000TEST</SBSN></HSI><MP><PN>Integrated Lights-Out 5 (iLO 5)</PN><FWRI>2.72</FWRI></MP></RIMP>");
        Assert.Equal("ProLiant DL380 Gen10", d!.Model);
        Assert.Equal("CZ0000TEST", d.Serial);
        Assert.Equal("server-management", d.Kind);
    }

    [Fact]
    public void Redfish_FindsMakerInOem()
    {
        Assert.Equal("Supermicro", OpenInfo.ParseRedfish("""{"RedfishVersion":"1.0.1","Oem":{"Supermicro":{}}}""")!.Maker);
        Assert.Null(OpenInfo.ParseRedfish("""{"hello":"world"}"""));
    }

    [Fact]
    public void Nut_ReadsModelAndCharge()
    {
        var d = OpenInfo.ParseNut("ups", "BEGIN LIST VAR ups\nVAR ups ups.mfr \"CPS\"\nVAR ups ups.model \"CP1500PFCLCD\"\nVAR ups ups.status \"OL\"\nVAR ups battery.charge \"100\"\nVAR ups battery.runtime \"1860\"\nEND LIST VAR ups\n");
        Assert.Equal("CP1500PFCLCD", d!.Model);
        Assert.Equal("ups", d.Kind);
        Assert.Contains("31 min left", d.Detail);
    }
}
