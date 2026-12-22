// Rebuilds src/Engine/Data/oui.db, the MAC maker database built into the engine (and so into every app using it).
//   dotnet run --project tools/OuiBuilder                 (downloads the latest sources)
//   dotnet run --project tools/OuiBuilder -- <folder>     (uses files already in <folder>)
using DOrlos.Network;

var output = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "Engine", "Data", "oui.db"));
Dictionary<string, byte[]> files;

if (args.Length > 0)
{
    var dir = args[0];
    var names = new Dictionary<string, string>
    {
        ["IEEE MA-L"] = "ieee_oui.csv", ["IEEE MA-M"] = "ieee_mam.csv", ["IEEE MA-S"] = "ieee_oui36.csv",
        ["IEEE IAB"] = "ieee_iab.csv", ["IEEE CID"] = "ieee_cid.csv", ["Wireshark manuf"] = "manuf.gz", ["maclookup.app"] = "maclookup.csv",
    };
    files = names.Where(kv => File.Exists(Path.Combine(dir, kv.Value)))
                 .ToDictionary(kv => kv.Key, kv => File.ReadAllBytes(Path.Combine(dir, kv.Value)));
}
else
{
    files = await OuiBuilder.DownloadAsync(new Progress<string>(Console.WriteLine), CancellationToken.None);
}

var sw = System.Diagnostics.Stopwatch.StartNew();
var result = OuiBuilder.Build(files);
Directory.CreateDirectory(Path.GetDirectoryName(output)!);
File.WriteAllBytes(output, result.Data);
Console.WriteLine($"{result.Summary}");
Console.WriteLine($"Wrote {result.Entries:N0} blocks, {result.Data.Length / 1024.0:N0} KB → {output} ({sw.ElapsedMilliseconds} ms)");

var db = OuiDatabase.Load(result.Data);
foreach (var t in db.CountByType().OrderByDescending(kv => kv.Value))
    Console.WriteLine($"  {DeviceTypes.Name(t.Key),-30} {t.Value,7:N0}");
