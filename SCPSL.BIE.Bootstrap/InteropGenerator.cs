using System.Reflection;
using System.Runtime.Loader;
using System.Text.RegularExpressions;
using BepInEx.Configuration;

namespace SCPSL.BIE.Bootstrap;

internal sealed class InteropGenerator
{
    private const string GeneratorResource = "SCPSL.BIE.Bootstrap.Il2CppInterop.Generator.dll";
    private const BindingFlags ManagerMembers = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static;
    private readonly Type manager;

    internal InteropGenerator(string interopDirectory, string hash)
    {
        manager = Assembly.Load("BepInEx.Unity.IL2CPP")
            .GetType("BepInEx.Unity.IL2CPP.Il2CppInteropManager", throwOnError: true)!;
        string outputDirectory = ReadPath("IL2CPPInteropAssemblyPath");
        StringComparison pathComparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        if (!string.Equals(Path.GetFullPath(outputDirectory), interopDirectory, pathComparison) ||
            !string.Equals((string?)FindManagerMethod("ComputeHash").Invoke(null, null), hash, StringComparison.Ordinal))
            throw new InvalidDataException("The interop cache is stale or belongs to a different BepInEx configuration.");
    }

    internal void Generate(string staging)
    {
        string unityLibraries = ReadPath("UnityBaseLibsDirectory");
        if (!Directory.Exists(unityLibraries))
            throw new DirectoryNotFoundException("BepInEx's extracted Unity base libraries are missing.");

        // Reuse BepInEx's Cpp2IL build, game and metadata paths, and processing layers.
        object? sourceAssemblies = FindManagerMethod("RunCpp2Il").Invoke(null, null);
        var context = new GeneratorLoadContext();
        try
        {
            using Stream dll = typeof(InteropGenerator).Assembly.GetManifestResourceStream(GeneratorResource)
                ?? throw new InvalidOperationException("The fixed Il2CppInterop generator is missing.");
            Assembly assembly = context.LoadFromStream(dll);
            Type optionsType = assembly.GetType("Il2CppInterop.Generator.GeneratorOptions", throwOnError: true)!;
            object options = Activator.CreateInstance(optionsType)!;
            optionsType.GetProperty("Source")!.SetValue(options, sourceAssemblies);
            optionsType.GetProperty("OutputDir")!.SetValue(options, staging);
            optionsType.GetProperty("UnityBaseLibsDir")!.SetValue(options, unityLibraries);
            if (ReadConfig<bool>("ScanMethodRefs"))
                optionsType.GetProperty("GameAssemblyPath")!.SetValue(options, ReadPath("GameAssemblyPath"));

            string regex = ReadConfig<string>("ConfigUnhollowerDeobfuscationRegex");
            if (!string.IsNullOrEmpty(regex))
                optionsType.GetProperty("ObfuscatedNamesRegex")!.SetValue(options, new Regex(regex));

            string renameMap = ReadPath("RenameMapPath");
            if (File.Exists(renameMap))
                optionsType.GetMethod("ReadRenameMap", new[] { typeof(string) })!.Invoke(options, new[] { renameMap });

            Type generatorType = assembly.GetType("Il2CppInterop.Generator.Il2CppInteropGenerator", throwOnError: true)!;
            Type runnerType = assembly.GetType("Il2CppInterop.Generator.Runners.InteropAssemblyGenerator", throwOnError: true)!;
            object generator = generatorType.GetMethod("Create")!.Invoke(null, new[] { options })!;
            try
            {
                runnerType.GetMethod("AddInteropAssemblyGenerator")!.Invoke(null, new[] { generator });
                generatorType.GetMethod("Run")!.Invoke(generator, null);
            }
            catch
            {
                (generator as IDisposable)?.Dispose();
                throw;
            }
        }
        finally
        {
            context.Unload();
        }
    }

    private MethodInfo FindManagerMethod(string name) => manager.GetMethod(name, ManagerMembers)
        ?? throw new MissingMethodException(manager.FullName, name);

    private string ReadPath(string name) =>
        manager.GetProperty(name, ManagerMembers)?.GetValue(null) as string
        ?? throw new MissingMemberException(manager.FullName, name);

    private T ReadConfig<T>(string name) =>
        manager.GetField(name, ManagerMembers)?.GetValue(null) is ConfigEntry<T> config
            ? config.Value
            : throw new MissingFieldException(manager.FullName, name);

    private sealed class GeneratorLoadContext() : AssemblyLoadContext(isCollectible: true)
    {
        protected override Assembly Load(AssemblyName assemblyName)
        {
            if (assemblyName.Name != "Il2CppInterop.Common")
                return Default.LoadFromAssemblyName(assemblyName);

            // Common holds global logger and xref state. The generator must have its own
            // copy because BepInEx has already started Il2CppInterop.Runtime.
            var runtimeCommon = Default.LoadFromAssemblyName(new AssemblyName("Il2CppInterop.Common"));
            using var stream = File.OpenRead(runtimeCommon.Location);
            return LoadFromStream(stream);
        }
    }
}
