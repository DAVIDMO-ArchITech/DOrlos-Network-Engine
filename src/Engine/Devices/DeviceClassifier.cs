using System.Text.RegularExpressions;

namespace DOrlos.Network;

/// <summary>
/// Works out what a device is from every clue a scan collected. Each clue votes for a type with a weight;
/// the strongest total wins, and the strongest clue is kept as the human-readable reason.
/// Weights: device's own description (UPnP / SNMP / web page) &gt; names &gt; port fingerprints &gt; MAC vendor &gt; TTL.
/// Software a computer runs (a database, mail, Plex, MQTT, Home Assistant) counts for very little on its own.
/// </summary>
public static class DeviceClassifier
{
    private sealed class Votes
    {
        public readonly Dictionary<DeviceType, (int Score, int Best, string Reason)> Map = new();
        public readonly List<TypeVote> All = new();
        public void Add(DeviceType t, int weight, string reason)
        {
            if (t == DeviceType.Unknown) return;
            All.Add(new TypeVote(t, weight, reason));
            Map.TryGetValue(t, out var cur);
            Map[t] = (cur.Score + weight, Math.Max(cur.Best, weight), weight > cur.Best ? reason : cur.Reason);
        }
    }

    // Text patterns seen in names, web titles, SNMP descriptions, UPnP models and server headers. The first rule that
    // matches wins, so the more specific kinds come first. Includes the maker words IT.Show recognizes devices by.
    private static readonly (Regex Re, DeviceType Type)[] TextRules = Build(
    [
        (@"\b(iLO|iDRAC|IPMI|Integrated Lights|Dell Remote Access|XClarity|IMM2?|BMC|Supermicro.*(BMC|IPMI)|Megarac|CIMC)\b", DeviceType.ServerManagement),
        (@"pfSense|OPNsense|FortiGate|Fortinet|SonicWall|WatchGuard|Sophos (XG|UTM|Firewall)|Palo Alto|PAN-OS|Check Point|Untangle|Firewalla|Barracuda|Netgate|FortiOS|SonicOS|GlobalProtect|Gaia Portal|SmartConsole|Fireware|Firebox|Cyberoam|ZyWALL|USG FLEX|Zyxel ATP|Adaptive Security|\bASDM\b|Firepower", DeviceType.Firewall),
        (@"\b(ESXi|VMware ESX|Proxmox|Hyper-V Server|XCP-ng|XenServer|Nutanix|vSphere)\b", DeviceType.Hypervisor),
        (@"Synology|DiskStation|\bDSM\b|QNAP|\bQTS\b|TrueNAS|FreeNAS|unRAID|ReadyNAS|My ?Cloud|TerraMaster|Asustor|OpenMediaVault|NETGEAR ReadyNAS|\bNAS\b", DeviceType.Nas),
        (@"\bNVR\b|\bDVR\b|XVR|Network Video Recorder|Blue Iris", DeviceType.Nvr),
        (@"Hikvision|\bDahua\b|Amcrest|Reolink|\bAxis\b.*(Camera|Network)|AXIS [A-Z]\d|Network Camera|IP ?Camera|\bIPC\b|\bwebcam\b|Hanwha|Wisenet|Vivotek|Uniview|Lorex|UniFi Protect|UVC\b|Foscam|Mobotix|Avigilon|Doorbell|DVRDVS|Web Service.*Camera", DeviceType.SecurityCamera),
        (@"Polycom|Yealink|Grandstream|\bSnom\b|Cisco IP Phone|Cisco SPA|Mitel|Avaya|Fanvil|\bSIP[- ]?(Phone|T\d)|VoIP|\bATA\b|Obihai|Spectralink|Poly (VVX|CCX|Edge)", DeviceType.IpPhone),
        (@"\bAPC\b|PowerChute|Network Management Card|\bUPS\b|Eaton|CyberPower|Vertiv|Liebert|Tripp ?Lite|\bPDU\b|SmartPower|Powerware|NetShelter", DeviceType.Ups),
        (@"Niagara|Tridium|\bBACnet\b|Johnson Controls|Metasys|\bTrane\b|Tracer|Carrier|i-Vu|Honeywell (WEBs|Building)|Distech|Automated Logic|WebCTRL|ecobee|Nest Thermostat|thermostat|\bHVAC\b|Daikin|Mitsubishi.*(Air|MELCloud)|Sensibo", DeviceType.Hvac),
        (@"\bHID\b|Mercury Security|Lenel|OnGuard|Software House|C•CURE|CCURE|Brivo|Paxton|Gallagher|\bAMAG\b|Genetec Synergis|Access Control|Door Controller|Card Reader|ZKTeco|Suprema|Verkada Access|Openpath|\bKisi\b|2N IP|Akuvox|DoorBird|Intercom", DeviceType.AccessControl),
        (@"LaserJet|OfficeJet|DeskJet|PageWide|Envy|\bHP (Color|Smart)|JetDirect|Brother|EPSON|Canon (iR|MF|LBP|PIXMA|imageRUNNER)|imageRUNNER|Lexmark|Xerox|WorkCentre|VersaLink|AltaLink|Ricoh|Kyocera|TASKalfa|ECOSYS|bizhub|Konica|Sharp MX|Zebra|ZTC|Dymo|Printer|\bMFP\b|Print Server|HP Embedded Web Server", DeviceType.Printer),
        (@"Sonos|Echo\b|Alexa|Google Home|Nest (Mini|Audio|Hub)|HomePod|Bose|Denon|HEOS|Marantz|Yamaha (AV|Receiver|MusicCast)|Bluesound|Speaker|Soundbar", DeviceType.SmartSpeaker),
        (@"Chromecast|Google TV|Android TV|\bRoku\b|Fire ?TV|AFT[A-Z]|Apple ?TV|AppleTV|\bTV\b|webOS|LG ?WebOS|Samsung.*(TV|Tizen)|Tizen|BRAVIA|Vizio|SmartCast|Hisense|\bTCL\b|NVIDIA SHIELD|Plex|Kodi|Media ?Player|MediaRenderer|DLNA|Projector", DeviceType.TvMedia),
        (@"Xbox|PlayStation|\bPS[345]\b|Nintendo|Switch Lite|Steam ?Deck|SteamOS", DeviceType.GameConsole),
        (@"Raspberry ?Pi|raspberrypi|\brpi\d?\b|Jetson|Odroid|BeagleBone|Orange ?Pi", DeviceType.SingleBoardComputer),
        (@"Home Assistant|Hubitat|SmartThings|Hue Bridge|Philips hue|\bHue\b|Shelly|Tasmota|ESPHome|\bESP[-_]|ESP32|ESP8266|Sonoff|Tuya|Smart ?Plug|Smart ?Switch|Smart ?Bulb|Wemo|\bLIFX\b|Nanoleaf|Lutron|Caseta|Ring\b|SimpliSafe|Wyze|Kasa|myQ|Roomba|iRobot|Roborock|Rachio|Withings|Sensor|Zigbee|Z-Wave|Matter Bridge|Thread Border|\bHub\b", DeviceType.SmartHome),
        (@"Crestron|AirMedia|ScreenBeam|Mersive|Solstice Pod|Airtame|Kramer VIA|WolfVision|Cynap|InstaShow|Extron|\bAMX\b|Biamp|\bQSC\b|Q-SYS|Shure|Barco|ClickShare|Poly Studio|Logitech (Rally|Tap|MeetUp)|Neat (Bar|Board)|Zoom Room|Webex (Room|Board|Desk)|Cisco (Room|Codec|TelePresence)|Dante|Lifesize|Owl Labs", DeviceType.AvConference),
        (@"RouterOS|MikroTik|OpenWrt|DD-WRT|Tomato|EdgeRouter|EdgeOS|UniFi (Dream|Gateway|Security Gateway|Cloud Gateway)|\bUDM\b|\bUSG\b|InternetGatewayDevice|WANDevice|Router|Gateway|Modem|\beero\b|Nighthawk|Orbi|Archer|Deco\b|FRITZ!Box|Linksys|Velop|ASUS (RT|GT)|\bRT-[A-Z]{1,2}\d|Livebox|Starlink|Xfinity|Arris|Technicolor|Sagemcom|Calix|Huawei (HG|EchoLife)|ZTE (F|H)\d|Speedport|DrayTek|Vigor|Peplink|Cradlepoint|WebFig|AsusWRT", DeviceType.Router),
        (@"Cisco (IOS|NX-OS|Catalyst|Nexus|Meraki|Small Business|CBS|SG\d)|Catalyst|Meraki|Aruba|ProCurve|ArubaOS|Juniper|JUNOS|EX\d{4}|Ruckus|UniFi (Switch|AP|U\d|Access)|\bUAP\b|\bUSW\b|Ubiquiti|EdgeSwitch|Netgear (GS|M4|XS)|ProSAFE|TP-Link (TL-SG|Omada|JetStream|EAP)|Omada|D-Link (DGS|DES)|Zyxel (GS|XGS|NWA|WAX)|Access Point|\bSwitch\b|HPE OfficeConnect|Comware|Dell (EMC )?Networking|Extreme|EXOS|Allied Telesis|Mikrotik SwOS|SwOS|Cambium|EnGenius|Fortinet FortiAP|FortiSwitch|Arista|PowerSwitch|J-Web", DeviceType.NetworkEquipment),
        (@"SIMATIC|Siemens S7|Allen-Bradley|Rockwell|ControlLogix|CompactLogix|Modicon|Schneider Electric.*(PLC|M\d{3})|Omron|Beckhoff|TwinCAT|Phoenix Contact|WAGO|Moxa|Red Lion|\bPLC\b|\bHMI\b|SCADA|Codesys|Lantronix|Digi Connect|Anybus", DeviceType.Industrial),
        (@"Windows Server|Server 20\d\d|Exchange|SharePoint|vCenter|Domain Controller|\bDC\d*\b|PowerEdge|ProLiant|ThinkSystem|Ubuntu Server|Red Hat Enterprise|CentOS|Debian.*server|\bsrv\d*\b|\bsql\d*\b", DeviceType.Server),
        (@"iPhone|iPad|iPod|Android|Galaxy|\bSM-[A-Z]\d|Pixel[- ]?\d|OnePlus|Xiaomi|Redmi|POCO|Huawei P\d|\bmoto[- ][a-z0-9]|motorola|Phone\b|Tablet|Kindle|Fire HD", DeviceType.PhoneTablet),
        (@"MacBook|iMac|Mac ?mini|Mac Pro|Mac Studio|DESKTOP-|LAPTOP-|\bPC\b|-PC\b|Workstation|ThinkPad|ThinkCentre|Latitude|OptiPlex|Precision|EliteBook|ProBook|EliteDesk|Surface|Inspiron|XPS|Vostro|Chromebook|ZenBook|VivoBook|Yoga|IdeaPad|Legion|Alienware|ROG|Predator|Aspire|Pavilion|Spectre", DeviceType.PC),
        (@"Tesla|ChargePoint|Wallbox|JuiceBox|EV Charger|Enphase|Envoy|SolarEdge|Powerwall|Generac", DeviceType.Vehicle),
        (@"Verifone|Ingenico|\bPAX\b|Clover|Square (Terminal|Register)|Toast|Point of Sale|\bPOS\b", DeviceType.PointOfSale),
    ]);

    private static (Regex, DeviceType)[] Build((string, DeviceType)[] rules) =>
        rules.Select(r => (new Regex(r.Item1, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled), r.Item2)).ToArray();

    private static readonly Regex CiscoPhoneHost = new(@"^SEP[0-9A-F]{12}$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex HpPrinterHost = new(@"^(NPI[0-9A-F]{6}|HP[0-9A-F]{6}|BRN[0-9A-F]{12}|BRW[0-9A-F]{12}|EPSON[0-9A-F]{6}|KM[0-9A-F]{6}|RNP[0-9A-F]{12})", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Weighs every clue and returns the winning type, its confidence and reason, every vote, and the OS guess.</summary>
    public static DeviceVerdict Classify(DeviceClues c)
    {
        var v = new Votes();
        // Software a box runs (a database, mail, Plex, the UniFi controller, net-snmp) runs on laptops just as well:
        // it only backs up a Server that the machine itself shows (Windows Server, server hardware, DC roles, server
        // names), and never makes one on its own.
        var services = new List<(int Weight, string Reason)>();

        if (c.IsThisPc) v.Add(DeviceType.ThisComputer, 1000, "This is the PC running the scan");
        if (c.IsGateway) v.Add(DeviceType.Router, 120, "Default gateway of this network");

        // 1) The device describing itself
        if (c.Upnp is { } u)
        {
            var dt = u.DeviceType ?? "";
            if (dt.Contains("InternetGatewayDevice")) v.Add(DeviceType.Router, 90, "UPnP: Internet gateway device");
            else if (dt.Contains("MediaRenderer") || dt.Contains("MediaServer") && !dt.Contains("NAS")) v.Add(DeviceType.TvMedia, 55, $"UPnP: {Tail(dt)}");
            else if (dt.Contains("Printer")) v.Add(DeviceType.Printer, 90, "UPnP: printer");
            else if (dt.Contains("ZonePlayer")) v.Add(DeviceType.SmartSpeaker, 90, "UPnP: Sonos player");
            else if (dt.Contains("DigitalSecurityCamera")) v.Add(DeviceType.SecurityCamera, 90, "UPnP: security camera");
            else if (dt.Contains("WLANAccessPoint")) v.Add(DeviceType.NetworkEquipment, 70, "UPnP: wireless access point");
            TextVotes(v, $"{u.Manufacturer} {u.Model} {u.ModelNumber} {u.FriendlyName}", 70, "UPnP model");
            TextVotes(v, u.Server, 25, "UPnP server");
        }
        if (c.Snmp is { } s)
        {
            TextVotes(v, s.Description, 75, "SNMP description");
            TextVotes(v, s.Name, 40, "SNMP name");
            // The device database knows ~15,000 exact model IDs from makers' MIB files: the strongest evidence there is.
            if (c.SnmpIdentity is { Type: not DeviceType.Unknown } id)
            {
                int weight = id.Match switch { SnmpMatch.Model => 110, SnmpMatch.Family => 95, _ => 50 };
                v.Add(id.Type, weight, $"SNMP ID: {id.DisplayName}");
            }
            if (c.Printer is { } pr) v.Add(DeviceType.Printer, 105, pr.Model is { } pm ? $"Printer MIB: {pm}" : "answers the standard Printer MIB");
            if (s.ObjectId is { } oid)
            {
                if (oid.StartsWith("1.3.6.1.4.1.311.")) v.Add(DeviceType.PC, 30, "SNMP: Windows");
                if (oid.StartsWith("1.3.6.1.4.1.8072.")) services.Add((15, "SNMP: Linux (net-snmp)"));
            }
        }
        foreach (var d in c.Discovery)
        {
            var (type, weight) = d.Kind switch
            {
                "camera" => (DeviceType.SecurityCamera, 100), "recorder" => (DeviceType.Nvr, 95), "printer" => (DeviceType.Printer, d.Source == "IPP" ? 100 : 85),
                "router" => (DeviceType.Router, 95), "network" => (DeviceType.NetworkEquipment, 90), "media" => (DeviceType.TvMedia, 85),
                "computer" => (DeviceType.PC, 40), "server-management" => (DeviceType.ServerManagement, 100), "hypervisor" => (DeviceType.Hypervisor, 100),
                "nas" => (DeviceType.Nas, 95), "smart-home" => (DeviceType.SmartHome, 95), "ups" => (DeviceType.Ups, 95), "server" => (DeviceType.Server, 70),
                _ => (DeviceType.Unknown, 0),
            };
            var said = d.MakerModel is { } mm ? $"{d.Source}: {mm}" : $"answers {d.Source}";
            if (type == DeviceType.Server) services.Add((weight, said));
            else if (type != DeviceType.Unknown) v.Add(type, weight, said);
            TextVotes(v, $"{d.Maker} {d.Model}", 70, $"{d.Source} model");
        }
        foreach (var w in c.Web)
        {
            TextVotes(v, w.Title, 60, "web page title");
            TextVotes(v, w.Realm, 55, "web login realm");
            TextVotes(v, w.Server, 30, "web server");
            TextVotes(v, w.CertSubject, 35, "certificate name");
        }

        // 2) Names
        foreach (var (name, label) in new[] { (c.NetBiosName, "NetBIOS name"), (c.DnsName, "DNS name"), (c.MdnsName, "Bonjour name") })
        {
            if (string.IsNullOrEmpty(name)) continue;
            var first = name.Split('.')[0];
            if (CiscoPhoneHost.IsMatch(first)) v.Add(DeviceType.IpPhone, 80, $"{label} “{first}” (Cisco phone naming)");
            if (HpPrinterHost.IsMatch(first)) v.Add(DeviceType.Printer, 70, $"{label} “{first}” (printer naming)");
            TextVotes(v, name.Replace('_', ' '), 50, label);
        }

        // 3) Port fingerprints
        var p = c.OpenPorts.ToHashSet();
        bool Has(params int[] ports) => ports.All(p.Contains);
        bool Any(params int[] ports) => ports.Any(p.Contains);
        // Apps a computer runs open these ports too (a Mac answers AirPlay, a PC runs Home Assistant or an MQTT broker):
        // on a box that already shows it is a computer they are only a faint hint.
        bool computer = Any(135, 139, 445, 3389) || c.Discovery.Any(d => d.Kind == "computer") || c.Snmp?.ObjectId?.StartsWith("1.3.6.1.4.1.311.") == true;
        int App(int weight) => computer ? AppWeight : weight;
        if (Any(9100, 515) || Has(631) && !Any(22, 445)) v.Add(DeviceType.Printer, 60, "printer ports open (9100/515/631)");
        if (Any(37777, 34567)) v.Add(DeviceType.Nvr, 55, "camera recorder port open");
        if (p.Contains(554) && !Any(445, 3389, 7000, 8008)) v.Add(DeviceType.SecurityCamera, 40, "RTSP video stream port open (554)");
        if (Any(5060, 5061, 2000)) v.Add(DeviceType.IpPhone, 35, "VoIP signalling port open (SIP/SCCP)");
        if (p.Contains(3389) && p.Contains(445)) v.Add(DeviceType.PC, 35, "Windows remote desktop + file sharing");
        else if (p.Contains(3389)) v.Add(DeviceType.PC, 25, "Remote desktop open");
        if (Any(88, 389, 636, 3268) && p.Contains(445)) v.Add(DeviceType.Server, 70, "Domain controller ports (Kerberos/LDAP)");
        if (Any(1433, 1521, 3306, 5432, 27017, 6379, 9200)) services.Add((40, "database server port open"));
        if (Any(25, 110, 143, 993, 995) && p.Contains(443)) services.Add((30, "mail server ports"));
        if (p.Contains(62078)) v.Add(DeviceType.PhoneTablet, 80, "iPhone/iPad sync port (62078)");
        if (p.Contains(5555)) v.Add(DeviceType.TvMedia, App(25), "Android debug port (5555)");
        if (Any(8008, 8009)) v.Add(DeviceType.TvMedia, 50, "Chromecast / Google Cast ports");
        if (Any(6466, 6467)) v.Add(DeviceType.TvMedia, 55, "Android TV remote ports");
        if (p.Contains(7000) && p.Contains(5000)) v.Add(DeviceType.TvMedia, App(30), "AirPlay ports");
        if (Any(3074)) v.Add(DeviceType.GameConsole, 50, "Xbox Live port");
        if (Any(9295)) v.Add(DeviceType.GameConsole, 50, "PlayStation remote play port");
        if (p.Contains(8123)) v.Add(DeviceType.SmartHome, App(60), "Home Assistant port (8123)");
        if (Any(6668, 6669)) v.Add(DeviceType.SmartHome, 55, "Tuya smart-device port (6668)");
        if (Any(1883, 8883)) v.Add(DeviceType.SmartHome, App(30), "MQTT (smart-home messaging) port");
        if (Any(502, 102, 44818, 20000)) v.Add(DeviceType.Industrial, 55, "industrial control port (Modbus/S7/EtherNet-IP/DNP3)");
        if (Any(8291, 8728)) v.Add(DeviceType.Router, 70, "MikroTik management ports");
        if (p.Contains(10001)) v.Add(DeviceType.NetworkEquipment, 25, "Ubiquiti discovery port");
        if (Any(7547)) v.Add(DeviceType.Router, 40, "ISP router management port (TR-069)");
        if (p.Contains(548)) v.Add(DeviceType.Nas, 25, "Apple file sharing (AFP)");
        if (p.Contains(5000) && p.Contains(5001) && !p.Contains(7000)) v.Add(DeviceType.Nas, 30, "NAS admin ports (5000/5001)");
        if (p.Contains(902)) v.Add(DeviceType.Hypervisor, 45, "VMware host port (902)");
        if (p.Contains(32400)) services.Add((25, "Plex media server"));
        if (p.Contains(23) && p.Contains(161) && !Any(445, 3389)) v.Add(DeviceType.NetworkEquipment, 25, "Telnet + SNMP management");
        if (Any(4899, 5900, 5800) && p.Contains(445)) v.Add(DeviceType.PC, 20, "remote control software (Radmin/VNC)");

        // 4) MAC vendor
        if (c.Oui is { } oui && oui.Type != DeviceType.Unknown)
            v.Add(oui.Type, oui.StrongType ? 45 : 18, $"MAC maker: {oui.Vendor}");
        if (c.RandomizedMac && c.Ttl is <= 64) v.Add(DeviceType.PhoneTablet, 30, "private (randomized) Wi-Fi address, typical of phones");

        // 5) TTL
        if (c.Ttl is int ttl)
        {
            if (ttl > 128) v.Add(DeviceType.NetworkEquipment, 12, $"TTL {ttl} (network device)");
            else if (ttl > 64) v.Add(DeviceType.PC, 10, $"TTL {ttl} (Windows)");
        }

        foreach (var b in c.Banners.Values) TextVotes(v, b, 30, "service greeting");
        if (v.Map.ContainsKey(DeviceType.Server)) foreach (var (_, r) in services) v.Add(DeviceType.Server, AppWeight, r);

        var os = c.IsThisPc ? System.Runtime.InteropServices.RuntimeInformation.OSDescription : GuessOs(c);
        var votes = v.All.OrderByDescending(x => x.Weight).ToList();
        if (v.Map.Count == 0) return new DeviceVerdict(DeviceType.Unknown, null, null, votes, os);

        // A gateway that says it is a firewall is a firewall: the gateway votes count for it.
        if (v.Map.TryGetValue(DeviceType.Firewall, out var fw) && fw.Best >= FirewallFolds && c.IsGateway && v.Map.Remove(DeviceType.Router, out var gw))
            v.Map[DeviceType.Firewall] = (fw.Score + gw.Score, Math.Max(fw.Best, gw.Best), fw.Reason + " (and it is the network's gateway)");
        // A recorder from a camera maker also serves RTSP: when it says it is a recorder, its camera votes count for NVR.
        if (v.Map.TryGetValue(DeviceType.Nvr, out var nvr) && nvr.Best >= NvrFolds && v.Map.Remove(DeviceType.SecurityCamera, out var cam))
            v.Map[DeviceType.Nvr] = (nvr.Score + cam.Score, nvr.Best, nvr.Reason);
        var best = v.Map.OrderByDescending(kv => kv.Value.Score).ThenByDescending(kv => kv.Value.Best).First();
        var confidence = best.Value.Score >= 70 ? "High" : best.Value.Score >= 35 ? "Medium" : "Low";
        return new DeviceVerdict(best.Key, confidence, best.Value.Reason, votes, os);
    }

    // A clue this strong lets the winner take the votes of the type it is often mistaken for.
    private const int FirewallFolds = 45, NvrFolds = 55;
    // What a service or app running on a computer is worth: a tie-breaker, never the deciding vote.
    private const int AppWeight = 5;

    /// <summary>
    /// True when a vote for <paramref name="t"/> counted toward <paramref name="type"/>: its own votes, plus the votes
    /// <see cref="Classify"/> folds in (a gateway that says it is a firewall takes the router votes; a recorder takes the camera votes).
    /// </summary>
    public static bool CountsForType(DeviceType type, IReadOnlyList<TypeVote> votes, bool isGateway, DeviceType t)
    {
        if (t == type) return true;
        int Best(DeviceType x) => votes.Where(v => v.Type == x).Select(v => v.Weight).DefaultIfEmpty(0).Max();
        return type == DeviceType.Firewall && t == DeviceType.Router && isGateway && Best(DeviceType.Firewall) >= FirewallFolds
            || type == DeviceType.Nvr && t == DeviceType.SecurityCamera && Best(DeviceType.Nvr) >= NvrFolds;
    }

    /// <summary>The strongest reasons behind the device's type, strongest first.</summary>
    public static List<string> Reasons(DeviceType type, IReadOnlyList<TypeVote> votes, bool isGateway, int max = 4) =>
        votes.Where(v => v.Weight > 0 && CountsForType(type, votes, isGateway, v.Type)).OrderByDescending(v => v.Weight).Select(v => v.Reason).Distinct().Take(max).ToList();

    /// <summary>The next most likely type and its strongest reason, when it scored at least 60% of the device's type.</summary>
    public static (DeviceType Type, string Reason)? CloseSecond(DeviceType type, IReadOnlyList<TypeVote> votes, bool isGateway)
    {
        var mine = votes.Where(v => CountsForType(type, votes, isGateway, v.Type)).Sum(v => v.Weight);
        var other = votes.Where(v => !CountsForType(type, votes, isGateway, v.Type)).GroupBy(v => v.Type)
            .Select(g => (Type: g.Key, Score: g.Sum(v => v.Weight), Reason: g.OrderByDescending(v => v.Weight).First().Reason))
            .OrderByDescending(x => x.Score).FirstOrDefault();
        return other.Score > 0 && other.Score >= mine * 0.6 ? (other.Type, other.Reason) : null;
    }

    private static void TextVotes(Votes v, string? text, int weight, string label)
    {
        if (string.IsNullOrWhiteSpace(text)) return;
        foreach (var (re, type) in TextRules)
        {
            var m = re.Match(text);
            if (m.Success) { v.Add(type, weight, $"{label} mentions “{m.Value.Trim()}”"); return; } // first (most specific) rule only
        }
    }

    /// <summary>The type the text rules give a piece of text (a model, a web title, a name), or Unknown.</summary>
    public static DeviceType TypeFromText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return DeviceType.Unknown;
        foreach (var (re, type) in TextRules) if (re.IsMatch(text)) return type;
        return DeviceType.Unknown;
    }

    private static string Tail(string urn) => Enumerable.Reverse(urn.Split(':')).Skip(1).FirstOrDefault() ?? urn;

    /// <summary>Best guess at the operating system, from the strongest clue available.</summary>
    public static string? GuessOs(DeviceClues c)
    {
        string all = string.Join(" ", c.Snmp?.Description, c.Upnp?.Server, string.Join(" ", c.Web.Select(w => w.Server)), string.Join(" ", c.Banners.Values));
        if (Regex.IsMatch(all, @"Windows|Microsoft-IIS|Microsoft-HTTPAPI", RegexOptions.IgnoreCase)) return "Windows";
        if (Regex.IsMatch(all, @"Cisco IOS|NX-OS", RegexOptions.IgnoreCase)) return "Cisco IOS";
        if (Regex.IsMatch(all, @"RouterOS", RegexOptions.IgnoreCase)) return "MikroTik RouterOS";
        if (Regex.IsMatch(all, @"Darwin|macOS|Mac OS", RegexOptions.IgnoreCase)) return "macOS";
        if (Regex.IsMatch(all, @"Android", RegexOptions.IgnoreCase)) return "Android";
        if (Regex.IsMatch(all, @"FreeBSD|pfSense|OPNsense|TrueNAS", RegexOptions.IgnoreCase)) return "FreeBSD";
        if (Regex.IsMatch(all, @"Ubuntu")) return "Linux (Ubuntu)";
        if (Regex.IsMatch(all, @"Debian")) return "Linux (Debian)";
        if (Regex.IsMatch(all, @"Linux|Ubuntu|Debian|OpenWrt|BusyBox|Synology|QNAP", RegexOptions.IgnoreCase)) return "Linux";
        if (c.OpenPorts.Contains(62078)) return "iOS / iPadOS";
        if (c.OpenPorts.Contains(3389) || c.OpenPorts.Contains(135) && c.OpenPorts.Contains(445)) return "Windows";
        if (c.Ttl is int ttl)
        {
            if (ttl > 128) return "Network OS (TTL 255)";
            if (ttl > 64) return "Windows (TTL 128)";
            // Bonjour plus TTL 64 is typical of Apple, but TVs, printers and Linux boxes answer Bonjour too: a known maker that
            // is not Apple rules Apple out.
            bool maybeApple = c.MdnsName != null && (c.Oui is null || c.Oui.Vendor.Contains("Apple", StringComparison.OrdinalIgnoreCase));
            return maybeApple ? "Apple / Linux (TTL 64)" : "Linux / Unix / embedded (TTL 64)";
        }
        return null;
    }
}
