// Rebuilds src/Engine/Data/reference.db.br, the reference database built into the engine (ports, services, port lists,
// brands, device families). See docs/REFERENCE-DB.md.
//   dotnet run --project tools/ReferenceBuilder                    (downloads the IANA port registry)
//   dotnet run --project tools/ReferenceBuilder -- <iana.csv>      (uses a copy already on disk)
//   add --check to validate everything without writing the database
// Research batches: each folder in data-intake/ (and data-intake/ itself) may hold ports-known.jsonl and devices.jsonl.
using System.IO.Compression;
using DOrlos.Network;

var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
var data = Path.Combine(root, "src", "Engine", "Data");
var output = Path.Combine(data, "reference.db.br");
bool checkOnly = args.Contains("--check");
var csvArg = args.FirstOrDefault(a => !a.StartsWith("--"));

byte[] iana;
if (csvArg is not null) iana = File.ReadAllBytes(csvArg);
else
{
    Console.WriteLine($"Downloading {ReferenceBuilder.IanaPortsUrl}");
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(90) };
    http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) DOrlosNetworkEngine/0.1");
    iana = await http.GetByteArrayAsync(ReferenceBuilder.IanaPortsUrl);
}

string Text(string path) => File.Exists(path) ? File.ReadAllText(path) : "";
var intake = new List<(string, string, string)>();
var intakeRoot = Path.Combine(root, "data-intake");
if (Directory.Exists(intakeRoot))
    foreach (var dir in new[] { intakeRoot }.Concat(Directory.GetDirectories(intakeRoot).Order()))
    {
        var ports = Text(Path.Combine(dir, "ports-known.jsonl"));
        var devices = Text(Path.Combine(dir, "devices.jsonl"));
        if (ports.Length + devices.Length > 0) intake.Add((Path.GetRelativePath(root, dir), ports, devices));
    }

var inputs = new ReferenceBuilder.Inputs(iana, Text(Path.Combine(data, "ports-known.jsonl")), Text(Path.Combine(data, "port-lists.json")),
    Text(Path.Combine(data, "brands.jsonl")), Text(Path.Combine(data, "devices.jsonl")), intake,
    Text(Path.Combine(data, "enterprise-numbers.tsv")));

var temp = Path.Combine(Path.GetTempPath(), $"reference-build-{Guid.NewGuid():N}.db");
var result = ReferenceBuilder.Build(inputs, temp);
foreach (var w in result.Warnings) Console.WriteLine("warning: " + w);
foreach (var e in result.Errors) Console.WriteLine("ERROR: " + e);
if (!result.Ok) { Console.WriteLine($"{result.Errors.Count} errors: nothing written."); return 1; }

foreach (var (k, v) in result.Counts) Console.WriteLine($"  {k,-22} {v,8:N0}");
if (checkOnly) { File.Delete(temp); Console.WriteLine("Check passed (nothing written)."); return 0; }

using (var input = File.OpenRead(temp))
using (var file = File.Create(output))
using (var br = new BrotliStream(file, CompressionLevel.SmallestSize))
    input.CopyTo(br);
Console.WriteLine($"Wrote {new FileInfo(temp).Length / 1024.0:N0} KB database, {new FileInfo(output).Length / 1024.0:N0} KB packed → {output}");
File.Delete(temp);
return 0;
