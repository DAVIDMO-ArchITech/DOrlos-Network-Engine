using System.Text;

namespace DOrlos.Network.Tests;

public class DiscoveryTests
{
    [Fact]
    public void Onvif_camera_probe_match()
    {
        var xml = """
            <?xml version="1.0" encoding="UTF-8"?>
            <SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
            <SOAP-ENV:Body><d:ProbeMatches><d:ProbeMatch>
              <d:Types>dn:NetworkVideoTransmitter</d:Types>
              <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Front%20Door onvif://www.onvif.org/hardware/DS-2CD2143G2-I onvif://www.onvif.org/location/country/usa</d:Scopes>
              <d:XAddrs>http://192.168.1.64/onvif/device_service</d:XAddrs>
            </d:ProbeMatch></d:ProbeMatches></SOAP-ENV:Body></SOAP-ENV:Envelope>
            """;
        var d = DiscoveryListener.ParseWsDiscovery(Encoding.UTF8.GetBytes(xml));
        Assert.NotNull(d);
        Assert.Equal("ONVIF", d.Source);
        Assert.Equal("camera", d.Kind);
        Assert.Equal("Front Door", d.Name);
        Assert.Equal("DS-2CD2143G2-I", d.Model);
    }

    [Fact]
    public void Ws_discovery_printer()
    {
        var xml = "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><e:Body><d:ProbeMatches><d:ProbeMatch><d:Types>wsdp:Device wprt:PrintDeviceType</d:Types></d:ProbeMatch></d:ProbeMatches></e:Body></e:Envelope>";
        Assert.Equal("printer", DiscoveryListener.ParseWsDiscovery(Encoding.UTF8.GetBytes(xml))?.Kind);
        Assert.Null(DiscoveryListener.ParseWsDiscovery(Encoding.UTF8.GetBytes("not xml")));
    }

    private static byte[] Tlv2(int type, string v) { var b = Encoding.ASCII.GetBytes(v); return [(byte)(type >> 8), (byte)type, (byte)(b.Length >> 8), (byte)b.Length, .. b]; }

    [Fact]
    public void Mikrotik_mndp()
    {
        byte[] pkt = [0, 0, 0, 1, .. Tlv2(5, "core-router"), .. Tlv2(7, "7.14.2 (stable)"), .. Tlv2(8, "MikroTik"), .. Tlv2(12, "CCR2004-16G-2S+"), .. Tlv2(16, "ether1")];
        var d = DiscoveryListener.ParseMndp(pkt);
        Assert.NotNull(d);
        Assert.Equal("core-router", d.Name);
        Assert.Equal("CCR2004-16G-2S+", d.Model);
        Assert.Equal("7.14.2 (stable)", d.Firmware);
        Assert.Equal("MikroTik CCR2004-16G-2S+", d.MakerModel);
    }

    private static byte[] Tlv1(int type, string v) { var b = Encoding.ASCII.GetBytes(v); return [(byte)type, (byte)(b.Length >> 8), (byte)b.Length, .. b]; }

    [Fact]
    public void Ubiquiti_discovery()
    {
        byte[] body = [.. Tlv1(0x0B, "office-ap"), .. Tlv1(0x0C, "U6LR"), .. Tlv1(0x03, "UAP6.6.55"), .. Tlv1(0x14, "U6-LR")];
        byte[] pkt = [1, 0, (byte)(body.Length >> 8), (byte)body.Length, .. body];
        var d = DiscoveryListener.ParseUbiquiti(pkt);
        Assert.NotNull(d);
        Assert.Equal("office-ap", d.Name);
        Assert.Equal("U6-LR", d.Model);
        Assert.Null(DiscoveryListener.ParseUbiquiti([1, 0, 0, 0]));   // our own request echoed back
    }

    [Fact]
    public void Ipp_request_and_response()
    {
        var req = DeviceProbes.IppRequest("ipp://10.0.0.5:631/ipp/print", ["printer-make-and-model", "printer-name"]);
        Assert.Equal(new byte[] { 2, 0, 0, 0x0B }, req[..4]);
        Assert.Equal(0x03, req[^1]);

        static byte[] A(byte tag, string n, string v) { var nb = Encoding.ASCII.GetBytes(n); var vb = Encoding.UTF8.GetBytes(v); return [tag, 0, (byte)nb.Length, .. nb, 0, (byte)vb.Length, .. vb]; }
        byte[] resp = [2, 0, 0, 0, 0, 0, 0, 1, 0x01, .. A(0x47, "attributes-charset", "utf-8"), 0x04,
            .. A(0x41, "printer-make-and-model", "HP LaserJet Pro M404dn"), .. A(0x42, "printer-name", "Front office"), 0x03];
        var attrs = DeviceProbes.ParseIpp(resp);
        Assert.Equal("HP LaserJet Pro M404dn", attrs["printer-make-and-model"]);
        Assert.Equal("Front office", attrs["printer-name"]);
        Assert.Empty(DeviceProbes.ParseIpp([2, 0, 0x04, 0x01, 0, 0, 0, 1, 0x03]));   // client-error status
    }

    [Fact]
    public void AirPlay_uuid_is_not_a_serial()
    {
        static byte[] Plist(string serial) => Encoding.UTF8.GetBytes(
            $"<plist><dict><key>name</key><string>Living Room</string><key>model</key><string>3820R2</string><key>manufacturer</key><string>Roku</string><key>serialNumber</key><string>{serial}</string></dict></plist>");
        Assert.Null(DeviceProbes.ParseAirPlay(Plist("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"))!.Serial);
        Assert.Equal("ABC1234567890", DeviceProbes.ParseAirPlay(Plist("ABC1234567890"))!.Serial);
    }
}
