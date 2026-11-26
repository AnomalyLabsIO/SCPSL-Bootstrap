using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;

namespace SCPSL.BIE.Bootstrap;

internal static class InteropRepair
{
    private const string HashFile = "assembly-hash.txt";
    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    internal static int Apply(string interopDirectory)
    {
        string directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(interopDirectory));
        string hashPath = Path.Combine(directory, HashFile);
        if (!File.Exists(hashPath))
            return 0;

        string lockPath = OperatingSystem.IsWindows() ? directory.ToUpperInvariant() : directory;
        string lockName = $"SCPSL.BIE.Bootstrap.{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(lockPath)))}";
        using var repairLock = new Mutex(false, lockName);
        try
        {
            if (!repairLock.WaitOne(TimeSpan.FromMinutes(1)))
                throw new IOException("Timed out waiting for the interop cache repair.");
        }
        catch (AbandonedMutexException)
        {
            // The current process acquired the mutex. Recheck the cache on disk.
        }

        try
        {
            if (!File.Exists(hashPath))
                return 0;

            // Unity 6.4 unstripping emitted some nested types without their declaring types.
            int damagedAssemblies = Directory.EnumerateFiles(directory, "UnityEngine.*.dll")
                .Count(HasOrphanedTypes);
            if (damagedAssemblies == 0)
                return 0;

            Rebuild(directory, hashPath);
            return damagedAssemblies;
        }
        finally
        {
            repairLock.ReleaseMutex();
        }
    }

    private static void Rebuild(string directory, string hashPath)
    {
        string[] originalFiles = GetCacheFiles(directory);
        if (!PathComparer.Equals(Path.GetFileName(directory), "interop"))
            throw new InvalidDataException("Expected BepInEx's generated interop directory.");

        string hash = File.ReadAllText(hashPath);
        var generator = new InteropGenerator(directory, hash);
        string staging = $"{directory}.scpsl-stage-{Guid.NewGuid():N}";
        string backup = $"{directory}.scpsl-backup-{Guid.NewGuid():N}";
        Directory.CreateDirectory(staging);
        try
        {
            generator.Generate(staging);
            File.WriteAllText(Path.Combine(staging, HashFile), hash);
            string[] generatedFiles = GetCacheFiles(staging);
            if (!new HashSet<string>(originalFiles, PathComparer).SetEquals(generatedFiles))
                throw new InvalidDataException("The rebuilt cache has a different file set.");

            foreach (string file in Directory.EnumerateFiles(staging, "*.dll"))
                ValidateAssembly(file);

            if (File.ReadAllText(hashPath) != hash)
                throw new IOException("BepInEx changed the interop cache during repair.");

            // The DLLs and method lookup databases form a single generation.
            Directory.Move(directory, backup);
            try
            {
                Directory.Move(staging, directory);
            }
            catch
            {
                Directory.Move(backup, directory);
                throw;
            }

            TryDelete(backup);
        }
        finally
        {
            TryDelete(staging);
        }
    }

    private static bool HasOrphanedTypes(string path)
    {
        using var stream = File.OpenRead(path);
        using var pe = new PEReader(stream);
        var metadata = pe.GetMetadataReader();
        return metadata.TypeDefinitions.Any(handle =>
        {
            var type = metadata.GetTypeDefinition(handle);
            return type.IsNested && type.GetDeclaringType().IsNil;
        });
    }

    private static void ValidateAssembly(string path)
    {
        using var stream = File.OpenRead(path);
        using var pe = new PEReader(stream);
        var metadata = pe.GetMetadataReader();
        var identities = new HashSet<(TypeDefinitionHandle Parent, string Namespace, string Name)>();
        foreach (TypeDefinitionHandle handle in metadata.TypeDefinitions)
        {
            var type = metadata.GetTypeDefinition(handle);
            var parent = type.GetDeclaringType();
            string ns = parent.IsNil ? metadata.GetString(type.Namespace) : string.Empty;
            string name = metadata.GetString(type.Name);
            if (type.IsNested == parent.IsNil || !identities.Add((parent, ns, name)))
                throw new InvalidDataException($"Rebuilt assembly {Path.GetFileName(path)} has invalid metadata for {name}.");
        }
    }

    private static string[] GetCacheFiles(string directory)
    {
        if (File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint) ||
            Directory.EnumerateFileSystemEntries(directory).Any(path =>
                (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0))
            throw new IOException("Expected a flat interop cache without links.");

        return Directory.EnumerateFiles(directory).Select(Path.GetFileName).OfType<string>().ToArray();
    }

    private static void TryDelete(string directory)
    {
        if (!Directory.Exists(directory))
            return;

        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (IOException)
        {
            // A cache in use can be left for later cleanup.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
