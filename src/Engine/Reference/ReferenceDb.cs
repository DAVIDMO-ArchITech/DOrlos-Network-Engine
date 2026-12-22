using System.IO.Compression;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

namespace DOrlos.Network;

/// <summary>
/// The reference database built into the engine (ports, services, port lists, brands, device families).
/// It ships compressed inside the engine. On first use it is unpacked once to a cache folder and then opened read-only.
/// </summary>
public static class ReferenceDb
{
    private const string Resource = "DOrlos.Network.reference.db.br";
    private static readonly Lock _gate = new();
    private static string? _path;

    /// <summary>
    /// Where the unpacked copy is kept. Defaults to %LOCALAPPDATA%\DOrlos\NetworkEngine (or the temp folder if that fails).
    /// Set it before first use to change it.
    /// </summary>
    public static string? CacheFolder { get; set; }

    /// <summary>The path of the unpacked database file, unpacking it if needed.</summary>
    public static string FilePath
    {
        get { lock (_gate) return _path ??= Unpack(); }
    }

    /// <summary>A new read-only connection to the reference database. Dispose it when done.</summary>
    public static SqliteConnection Open()
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = FilePath, Mode = SqliteOpenMode.ReadOnly }.ToString());
        c.Open();
        return c;
    }

    /// <summary>Opens any reference database file read-only (for tests and the builder tool).</summary>
    public static SqliteConnection OpenFile(string path)
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        c.Open();
        return c;
    }

    private static string Unpack()
    {
        byte[] packed;
        using (var s = typeof(ReferenceDb).Assembly.GetManifestResourceStream(Resource)
                       ?? throw new InvalidOperationException("The built-in reference database is missing."))
        using (var ms = new MemoryStream())
        {
            s.CopyTo(ms);
            packed = ms.ToArray();
        }
        var name = $"reference-{Convert.ToHexString(SHA256.HashData(packed))[..16].ToLowerInvariant()}.db";

        foreach (var folder in Folders())
        {
            try
            {
                Directory.CreateDirectory(folder);
                var path = Path.Combine(folder, name);
                if (File.Exists(path)) return path;
                var temp = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
                using (var input = new BrotliStream(new MemoryStream(packed), CompressionMode.Decompress))
                using (var output = File.Create(temp))
                    input.CopyTo(output);
                try { File.Move(temp, path); }
                catch (IOException) when (File.Exists(path)) { File.Delete(temp); }   // another process got there first
                RemoveOld(folder, name);
                return path;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        throw new IOException("Couldn't unpack the reference database to any cache folder.");
    }

    private static IEnumerable<string> Folders()
    {
        if (CacheFolder is { } f) yield return f;
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (local.Length > 0) yield return Path.Combine(local, "DOrlos", "NetworkEngine");
        yield return Path.Combine(Path.GetTempPath(), "DOrlos", "NetworkEngine");
    }

    /// <summary>Deletes older unpacked versions (best effort: a file still open elsewhere is left alone).</summary>
    private static void RemoveOld(string folder, string keep)
    {
        foreach (var f in Directory.EnumerateFiles(folder, "reference-*.db"))
            if (!Path.GetFileName(f).Equals(keep, StringComparison.OrdinalIgnoreCase))
                try { File.Delete(f); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
