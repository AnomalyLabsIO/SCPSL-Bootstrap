using System.Reflection;
using AssetsTools.NET.Extra;
using MelonLoader;
using MelonLoader.InternalUtils;
using MelonLoader.Utils;

namespace SCPSL.ML.Bootstrap;

internal static class GameVersionRepair
{
    private const string SchemaVersion = "6000.4.11f1";
    private const uint Windows64BuildTarget = 19;
    private const string PlayerSettingsPackage = "SCPSL.ML.Bootstrap.PlayerSettings.6000.4.11f1.tpk";

    internal static void Apply()
    {
        if (HasGameVersion(UnityInformationHandler.GameVersion))
            return;

        var dataDirectory = MelonEnvironment.UnityGameDataDirectory;
        if (string.IsNullOrEmpty(dataDirectory))
            return;

        var assetPath = Path.Combine(dataDirectory, "globalgamemanagers");
        if (!File.Exists(assetPath))
            return;

        var version = ReadPlayerSettingsVersion(assetPath);
        if (version is null)
            return;

        var setter = typeof(UnityInformationHandler)
            .GetProperty(nameof(UnityInformationHandler.GameVersion))
            ?.GetSetMethod(nonPublic: true)
            ?? throw new MissingMethodException("MelonLoader's GameVersion setter is unavailable.");
        setter.Invoke(null, new object[] { version });
        MelonLogger.Msg($"Recovered SCP:SL game version {version} from PlayerSettings.");
        RefreshConsoleTitle(version);
    }

    private static void RefreshConsoleTitle(string version)
    {
        try
        {
            // Use the loader's formatter so the title keeps its theme and respects dont_set_title.
            var setTitle = typeof(MelonUtils).Assembly.GetType("MelonLoader.InternalUtils.BootstrapInterop")
                ?.GetMethod("SetDefaultConsoleTitleWithGameName", BindingFlags.Static | BindingFlags.NonPublic)
                ?? throw new MissingMethodException("MelonLoader's default console title formatter is unavailable.");
            setTitle.Invoke(null, new object[] { UnityInformationHandler.GameName, version });
        }
        catch (Exception exception)
        {
            MelonLogger.Warning($"Could not refresh the console title after recovering the game version. {exception.GetBaseException().Message}");
        }
    }

    internal static string? ReadPlayerSettingsVersion(string assetPath)
    {
        var assets = new AssetsManager();
        try
        {
            var instance = assets.LoadAssetsFile(assetPath, loadDeps: false);
            var file = instance.file;
            var settings = file.GetAssetsOfType(AssetClassID.PlayerSettings);
            if (settings.Count != 1)
                throw new InvalidDataException("Expected one PlayerSettings object in globalgamemanagers.");

            var playerSettings = settings[0];
            var metadata = file.Metadata;
            var readFlags = AssetReadFlags.None;

            if (metadata.UnityVersion == SchemaVersion && metadata.TargetPlatform == Windows64BuildTarget)
            {
                // The verified Windows layout also handles files with an incompatible embedded PlayerSettings tree.
                using var package = typeof(GameVersionRepair).Assembly.GetManifestResourceStream(PlayerSettingsPackage)
                    ?? throw new InvalidOperationException($"Embedded PlayerSettings schema {PlayerSettingsPackage} is unavailable.");
                assets.LoadClassPackage(package);
                assets.LoadClassDatabaseFromPackage(metadata.UnityVersion);
                readFlags = AssetReadFlags.ForceFromCldb;
            }
            else if (!metadata.TypeTreeEnabled ||
                metadata.FindTypeTreeTypeByID(playerSettings.TypeId, playerSettings.GetScriptIndex(file))?.Nodes.Count is not > 0)
            {
                return null;
            }

            var bundleVersion = assets.GetBaseField(instance, playerSettings, readFlags).Get("bundleVersion");
            if (bundleVersion is null || bundleVersion.IsDummy || bundleVersion.TypeName != "string" ||
                !HasGameVersion(bundleVersion.AsString))
            {
                throw new InvalidDataException("PlayerSettings does not contain a readable bundleVersion.");
            }

            return bundleVersion.AsString;
        }
        finally
        {
            assets.UnloadAll(unloadClassData: true);
        }
    }

    private static bool HasGameVersion(string? version) =>
        !string.IsNullOrWhiteSpace(version) && !string.Equals(version, "UNKNOWN", StringComparison.OrdinalIgnoreCase);
}
