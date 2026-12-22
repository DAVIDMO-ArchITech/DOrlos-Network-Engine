using System.Text.RegularExpressions;

namespace DOrlos.Network;

/// <summary>
/// Maps a MAC vendor name to the kind of device that vendor usually makes.
/// "Strong" means the vendor makes almost nothing else (e.g. Hikvision → camera).
/// "Weak" means it's only the most likely guess (e.g. Apple → phone/tablet), and live evidence
/// from the scan (ports, names, web pages, SNMP, UPnP) should win.
/// This list is curated for D.Orlo's Multi-Net Scanner; add rules freely.
/// </summary>
public static class VendorRules
{
    private static readonly (Regex Re, DeviceType Type, bool Strong)[] Rules = Build(
    [
        // ── Virtual machines (exact OUIs of hypervisor NICs are matched by vendor name) ──
        (@"\bVMware\b", DeviceType.VirtualMachine, true),
        (@"\bParallels\b", DeviceType.VirtualMachine, true),
        (@"\bXensource\b|\bXen\b", DeviceType.VirtualMachine, true),
        (@"\bQEMU\b|Red Hat", DeviceType.VirtualMachine, false),
        (@"PCS Systemtechnik|\bVirtualBox\b|Oracle VirtualBox", DeviceType.VirtualMachine, true),

        // ── Security cameras / recorders ──
        (@"Hikvision|Hangzhou Hikvision|EZVIZ", DeviceType.SecurityCamera, true),
        (@"Dahua|Zhejiang Dahua|Amcrest|Lorex|Swann|Reolink|Uniview|Zhejiang Uniview|Hanwha|Samsung Techwin|Vivotek|Avigilon|Axis Communications|Mobotix|Arecont|Verkada|Wyze|Arlo|Ring LLC|Milesight|Tiandy|Provision-ISR|GeoVision|IDIS|Pelco|Bosch Security|Hanwha Vision|Eagle Eye Networks|Rhombus|Wisenet|Annke|Foscam|Sercomm.*Camera|Speco|Digital Watchdog|i-PRO|Panasonic i-PRO|Illustra|American Dynamics|Sunell|Kedacom|Ubiquiti.*Camera|XM Technology|Hangzhou Xiongmai|Jovision", DeviceType.SecurityCamera, true),
        (@"Genetec|Milestone Systems|Exacq|Network Optix", DeviceType.Nvr, true),

        // ── IP phones / VoIP ──
        (@"magicJack|Magicjack|\bOoma\b|Vonage|Polycom|Yealink|Grandstream|Snom|Mitel|Aastra|Avaya|ShoreTel|Fanvil|Htek|Obihai|Cisco SPVTG|Gigaset|Panasonic.*Communications|Spectralink|Ascom|Algo Communication|CyberData|Poly\b|Vtech Telecom|Escene|Akuvox|2N Telekomunikace", DeviceType.IpPhone, true),

        // ── UPS / power ──
        (@"American Power Conversion|Schneider Electric IT|\bAPC\b|CyberPower|Cyber Power|\bEaton\b|Powerware|Vertiv|Liebert|Emerson Network Power|Tripp Lite|Riello|Socomec|Delta Electronics|Server Technology|Raritan|\bGeist\b|Legrand.*Power|Minuteman|Panduit", DeviceType.Ups, true),

        // ── HVAC / building automation ──
        (@"Johnson Controls|\bTrane\b|\bCarrier\b|Daikin|Mitsubishi Electric.*(Air|Building)|Lennox|Distech|Tridium|Automated Logic|Delta Controls|Reliable Controls|KMC Controls|Belimo|Siemens Building|Schneider Electric Buildings|Honeywell.*Building|Alerton|Contemporary Controls|Loytec|Sauter|Viessmann|Bosch Thermotechnik|ecobee|\bNest Labs\b|Sensibo|\bMysa\b|Aprilaire|Rheem|Navien|Fujitsu General|LG.*HVAC|Ingersoll|Ecoer", DeviceType.Hvac, true),

        // ── Access control / card readers / intercom ──
        (@"HID Global|\bHID Corporation\b|\bHID\b|Lenel|LenelS2|S2 Security|Software House|Brivo|Paxton|Gallagher|AMAG|Mercury Security|Allegion|Schlage|ASSA ABLOY|Openpath|Kisi|Salto Systems|Suprema|ZKTeco|Axis.*Door|Avigilon.*Access|Keri Systems|Feenics|dormakaba|\bKaba\b|Identiv|Vanderbilt|Bosch.*Access|Nedap|Doorbird|Bird Home Automation|ButterflyMX|Aiphone|Commend", DeviceType.AccessControl, true),

        // ── Printers ──
        (@"Brother Industries|Seiko Epson|Lexmark|Xerox|Ricoh|Kyocera|Konica Minolta|Sharp Corporation|Toshiba TEC|Zebra Technologies|Oki Electric|OKI Data|Dymo|Sato Corporation|Fuji Xerox|FUJIFILM Business|Pantum|Printronix|TSC Auto|\bCanon\b", DeviceType.Printer, true),

        // ── NAS / storage ──
        (@"Synology|QNAP|Buffalo|Western Digital|Seagate|Drobo|Asustor|TerraMaster|NetApp|Pure Storage|iXsystems|Infortrend|Promise Technology|Thecus|LaCie", DeviceType.Nas, true),

        // ── Server management controllers ──
        (@"Super Micro|Supermicro|Quanta Cloud|American Megatrends|Aspeed", DeviceType.Server, false),

        // ── Firewalls ──
        (@"Fortinet|Palo Alto Networks|SonicWall|WatchGuard|Check Point|Sophos|Barracuda|Forcepoint|Netgate|Stormshield|Untangle|Zscaler", DeviceType.Firewall, true),

        // ── Routers / gateways / modems ──
        (@"\bArris\b|Technicolor|Sagemcom|Calix|Askey|Actiontec|Hitron|Compal Broadband|\bUbee\b|Zhone|\bDZS\b|ADTRAN|Nokia Shanghai Bell|Nokia Solutions|Alcatel-Lucent|Huawei.*Device|\bZTE\b|Fiberhome|Sercomm|AVM GmbH|Draytek|Peplink|Cradlepoint|Inseego|Franklin Wireless|Sierra Wireless|Teltonika|Pace plc|2Wire|Motorola Mobility.*Home|Commscope|Vantiva|Plume Design|\beero\b|Nighthawk|Starlink|Space Exploration Technologies", DeviceType.Router, true),
        (@"MikroTik|Routerboard|TP-LINK|TP-Link|Netgear|D-Link|Linksys|Belkin|ASUSTek.*Router|\bTenda\b|Mercusys|Zyxel|Buffalo.*Wireless|GL Technologies|Cudy|Wavlink|Xiaomi.*Router|Edimax|TRENDnet|Totolink|Comfast|Shenzhen Four Seas|\bNetis\b", DeviceType.Router, false),

        // ── Switches / access points / network gear ──
        (@"Cisco|Meraki|Juniper|\bAruba\b|Hewlett Packard Enterprise|\bHPE\b|Extreme Networks|Ruckus|Ubiquiti|Cambium|Allied Telesis|Brocade|Arista|Dell.*Networking|Netgear.*Pro|EnGenius|Mist Systems|Aerohive|Fortinet.*AP|Edgecore|Accton|Mellanox|NVIDIA.*Networking|H3C|Ruijie|Grandstream.*Wireless|Proxim|Siklu|Mimosa|Tachyon|Alcatel-Lucent Enterprise|Enterasys|Avaya.*Data|Nortel|Foundry|Extreme|Netonix|Planet Technology|Moxa|Hirschmann|Westermo|Lantronix|Digi International|\bPerle\b", DeviceType.NetworkEquipment, true),

        // ── Industrial / PLC ──
        (@"Rockwell|Allen-Bradley|Siemens AG|Schneider Electric|Mitsubishi Electric|Omron|Beckhoff|Phoenix Contact|\bWAGO\b|B&R|Bachmann|Yokogawa|Emerson Process|Fanuc|Keyence|Turck|Pilz|\bABB\b|GE Fanuc|Red Lion|ProSoft|HMS Industrial|Anybus|Opto 22|Advantech|Weidmüller|Weidmuller|Festo|SICK AG|Banner Engineering|Ifm electronic|Danfoss|Lenze|SEW-Eurodrive|Yaskawa|Kollmorgen|Bosch Rexroth|Endress|Krohne|\bHach\b|Badger Meter", DeviceType.Industrial, true),

        // ── AV / conferencing ──
        (@"Crestron|Extron|\bAMX\b|Biamp|\bQSC\b|\bShure\b|Sennheiser|\bBarco\b|Logitech.*(Rally|Video)|Zoom Video|\bNeat\b|Owl Labs|Bose Professional|Audinate|\bDante\b|Atlona|\bKramer\b|\bChristie\b|Epson.*Projector|Optoma|BenQ|ViewSonic|NEC Display|Sharp NEC|Panasonic.*Projector|\bHarman\b|Lightware|Liberty AV|Blustream|Just Add Power|Visionary Solutions|ClearOne|Lifesize|Huddly|Cisco.*Webex", DeviceType.AvConference, true),

        // ── Smart speakers / media / TV ──
        (@"\bSonos\b|\bBose\b|Denon|Marantz|Sound United|Yamaha|Onkyo|Pioneer|Bang & Olufsen|Harman.*Kardon|Bluesound|Lenbrook|Devialet|Libratone", DeviceType.SmartSpeaker, true),
        (@"\bRoku\b|\bVizio\b|\bTCL\b|\bHisense\b|Skyworth|Nvidia.*Shield|TiVo|\bSling\b|Netflix|Apple TV|Chromecast|Funai|\bElement Electronics\b|Universal Electronics|Sharp.*TV|Philips.*TV|TP Vision", DeviceType.TvMedia, true),

        // ── Game consoles ──
        (@"Nintendo|Sony Interactive|Sony Computer Entertainment|Valve Corporation|Microsoft.*Xbox", DeviceType.GameConsole, true),

        // ── Smart home / IoT ──
        (@"Espressif|Tuya|Shelly|Allterco|Itead|Sonoff|\bWemo\b|LIFX|Philips Lighting|Signify|Lutron|Wiz Connected|Govee|Meross|\bKasa\b|SwitchBot|Wonderlabs|Chamberlain|myQ|SimpliSafe|\bADT\b|Vivint|Alarm\.com|Resideo|August Home|\bYale\b|\bLevel Home\b|\bTile\b|SmartThings|Hubitat|Aqara|Lumi United|Ecovacs|iRobot|Roborock|Dreame|\bShark\b|Rachio|Rain Bird|Ezviz|Withings|Eight Sleep|Molekule|Dyson|Midea|Haier|Whirlpool|GE Appliances|Electrolux|Miele|BSH Haus|Samsung.*Appliance|\bWeber\b|Traeger|Particle Industries|Silicon Labs|Nordic Semiconductor|Texas Instruments|Microchip|Murata|AzureWave|Realtek.*IoT|Beijing Xiaomi Electronics|Xiaomi Communications|Leedarson|Wistron Neweb|Universal Global Scientific|Hui Zhou Gaoshengda|Shenzhen.*Smart|Broadlink|Hangzhou.*Smart|Feit Electric|Sengled|Nanoleaf", DeviceType.SmartHome, false),

        // ── Single-board computers ──
        (@"Raspberry Pi|Hardkernel|Pine64|Libre Computer|BeagleBoard|Banana Pi|Radxa|Orange Pi|Seeed", DeviceType.SingleBoardComputer, true),

        // ── Point of sale / medical / vehicles / wearables ──
        (@"Verifone|Ingenico|PAX Technology|Square,? Inc|Clover Network|\bToast\b|\bNCR\b|Diebold|Elo Touch|Posiflex|Star Micronics", DeviceType.PointOfSale, true),
        (@"GE Healthcare|Philips Medical|Medtronic|Baxter|Becton|Dräger|Drager|Mindray|Nihon Kohden|Spacelabs|Masimo|Welch Allyn|Hillrom|Stryker|\bZoll\b|Smiths Medical|ICU Medical|Abbott|Dexcom|ResMed", DeviceType.Medical, true),
        (@"\bTesla\b|ChargePoint|Wallbox|Enphase|SolarEdge|Generac|Juicebox|Emporia|ABB.*E-mobility|Rivian|\bFord Motor\b|General Motors|Volkswagen|\bBMW\b|Mercedes|Toyota|Honda Motor|Hyundai|\bKia\b", DeviceType.Vehicle, false),
        (@"Fitbit|Garmin|Fossil|Polar Electro|Suunto|Whoop|\bOura\b", DeviceType.Wearable, true),

        // ── Phones / tablets (weak: these vendors also make PCs, TVs, etc.) ──
        (@"Apple, Inc|Apple Inc", DeviceType.PhoneTablet, false),
        (@"TINNO|Wingtech|Longcheer|Huaqin|BLU Products|Sonim|Samsung Electronics|OnePlus|Oppo|vivo Mobile|Realme|Huawei Technologies|Honor Device|Motorola Mobility|Lenovo Mobile|Nokia Corporation|HMD Global|Xiaomi|Google, Inc|Google LLC|Sony Mobile|Sony Ericsson|HTC Corporation|BlackBerry|Research In Motion|Zebra.*Mobile|Kyocera.*Mobile|Sharp.*Mobile|Fairphone|Nothing Technology|\bInfinix\b|\bTecno\b|Transsion|\bMeizu\b|Amazon Technologies|Lab126", DeviceType.PhoneTablet, false),

        // ── PCs (NIC makers inside laptops/desktops; weak) ──
        (@"Cloud Network Technology|Hon Hai Precision|Intel Corporate|Intel Corporation|Realtek|Liteon|Lite-On|Dell Inc|Dell Technologies|Lenovo|Hewlett Packard|HP Inc|ASUSTek|Micro-Star|\bMSI\b|Gigabyte|Giga-Byte|ASRock|\bAcer\b|Microsoft Corporation|Framework Computer|Rivet Networks|Killer Networks|Qualcomm Atheros|Atheros|Broadcom|MediaTek|Foxconn|Hon Hai|Pegatron|Wistron|Compal Information|Quanta Computer|Clevo|Gemtek|AzureWave Technology|Chicony|Toshiba|Fujitsu|Panasonic.*Computer|Elitegroup|Biostar|Shuttle|Zotac", DeviceType.PC, false),
    ]);

    private static (Regex, DeviceType, bool)[] Build((string Pattern, DeviceType Type, bool Strong)[] rules) =>
        rules.Select(r => (new Regex(r.Pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled), r.Type, r.Strong)).ToArray();

    public static (DeviceType Type, bool Strong) Classify(string? vendor)
    {
        if (string.IsNullOrWhiteSpace(vendor)) return (DeviceType.Unknown, false);
        foreach (var (re, type, strong) in Rules)
            if (re.IsMatch(vendor)) return (type, strong);
        return (DeviceType.Unknown, false);
    }
}
