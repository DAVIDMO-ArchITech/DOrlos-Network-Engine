namespace DOrlos.Network;

/// <summary>What kind of device something is. Stored as a byte in the MAC database, so only append new values.</summary>
public enum DeviceType : byte
{
    Unknown = 0,
    PC,                 // desktop / laptop / workstation
    Server,
    PhoneTablet,
    Router,             // router / gateway / modem
    NetworkEquipment,   // switch / access point / mesh / network appliance
    Firewall,
    Printer,
    SecurityCamera,
    Nvr,                // NVR / DVR recorder
    IpPhone,
    Ups,                // UPS / power distribution
    Hvac,               // HVAC / building automation
    AccessControl,      // card reader / door controller
    SmartHome,          // IoT / smart plugs / sensors
    SmartSpeaker,
    TvMedia,            // TV / streamer / media player
    GameConsole,
    Nas,
    VirtualMachine,
    SingleBoardComputer,
    Industrial,         // PLC / industrial control
    AvConference,       // AV control / conferencing
    ServerManagement,   // iLO / iDRAC / IPMI / BMC
    Hypervisor,
    PointOfSale,
    Medical,
    Wearable,
    Vehicle,            // car / EV charger
    ThisComputer,
}

public static class DeviceTypes
{
    public static string Name(DeviceType t) => t switch
    {
        DeviceType.PC => "PC / Laptop",
        DeviceType.Server => "Server",
        DeviceType.PhoneTablet => "Phone / Tablet",
        DeviceType.Router => "Router / Gateway",
        DeviceType.NetworkEquipment => "Network Equipment",
        DeviceType.Firewall => "Firewall",
        DeviceType.Printer => "Printer / Scanner",
        DeviceType.SecurityCamera => "Security Camera",
        DeviceType.Nvr => "NVR / DVR",
        DeviceType.IpPhone => "IP Phone",
        DeviceType.Ups => "UPS / Power",
        DeviceType.Hvac => "HVAC / Building Automation",
        DeviceType.AccessControl => "Access Control / Card Reader",
        DeviceType.SmartHome => "Smart Device / IoT",
        DeviceType.SmartSpeaker => "Smart Speaker",
        DeviceType.TvMedia => "TV / Media Player",
        DeviceType.GameConsole => "Game Console",
        DeviceType.Nas => "NAS / Storage",
        DeviceType.VirtualMachine => "Virtual Machine",
        DeviceType.SingleBoardComputer => "Single-Board Computer",
        DeviceType.Industrial => "Industrial / PLC",
        DeviceType.AvConference => "AV / Conferencing",
        DeviceType.ServerManagement => "Server Management (BMC)",
        DeviceType.Hypervisor => "Hypervisor",
        DeviceType.PointOfSale => "Point of Sale",
        DeviceType.Medical => "Medical Device",
        DeviceType.Wearable => "Wearable",
        DeviceType.Vehicle => "Vehicle / EV Charger",
        DeviceType.ThisComputer => "This PC",
        _ => "",
    };

    /// <summary>Segoe Fluent Icons glyph for each type.</summary>
    public static string Glyph(DeviceType t) => t switch
    {
        DeviceType.PC => "",
        DeviceType.Server => "",
        DeviceType.PhoneTablet => "",
        DeviceType.Router => "",
        DeviceType.NetworkEquipment => "",
        DeviceType.Firewall => "",
        DeviceType.Printer => "",
        DeviceType.SecurityCamera => "",
        DeviceType.Nvr => "",
        DeviceType.IpPhone => "",
        DeviceType.Ups => "",
        DeviceType.Hvac => "",
        DeviceType.AccessControl => "",
        DeviceType.SmartHome => "",
        DeviceType.SmartSpeaker => "",
        DeviceType.TvMedia => "",
        DeviceType.GameConsole => "",
        DeviceType.Nas => "",
        DeviceType.VirtualMachine => "",
        DeviceType.SingleBoardComputer => "",
        DeviceType.Industrial => "",
        DeviceType.AvConference => "",
        DeviceType.ServerManagement => "",
        DeviceType.Hypervisor => "",
        DeviceType.PointOfSale => "",
        DeviceType.Medical => "",
        DeviceType.Wearable => "",
        DeviceType.Vehicle => "",
        DeviceType.ThisComputer => "",
        _ => "",
    };
}
