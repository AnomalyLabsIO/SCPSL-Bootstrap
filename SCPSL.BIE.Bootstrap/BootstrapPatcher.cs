using BepInEx;
using BepInEx.Preloader.Core.Patching;
using SCPSL.Bootstrap;

namespace SCPSL.BIE.Bootstrap;

[PatcherPluginInfo("SCPSL.BIE.Bootstrap", "SCPSL.BIE.Bootstrap", "1.0.0")]
public sealed class BootstrapPatcher : BasePatcher
{
    private static bool IsScpsl => string.Equals(Paths.ProcessName, "SCPSL", StringComparison.OrdinalIgnoreCase);

    public BootstrapPatcher()
    {
        if (!IsScpsl)
            return;

        string? interopDirectory = Environment.GetEnvironmentVariable("IL2CPP_INTEROP_DATABASES_LOCATION");
        if (string.IsNullOrWhiteSpace(interopDirectory))
            return;

        // BepInEx constructs patchers before opening interop DLLs, then calls Initialize later.
        try
        {
            int repairedCount = InteropRepair.Apply(interopDirectory);
            if (repairedCount > 0)
                Log.LogInfo($"Rebuilt the BepInEx interop cache to repair malformed types in {repairedCount} Unity assemblies.");
        }
        catch (Exception exception)
        {
            Log.LogWarning($"Could not repair SCP:SL BepInEx interop assemblies. {exception}");
        }
    }

    public override void Finalizer()
    {
        if (!IsScpsl)
            return;

        try
        {
            if (ModdedStatus.Apply())
                Log.LogInfo("Set CustomNetworkManager.Modded to true.");
        }
        catch (Exception exception)
        {
            Log.LogWarning($"Could not set CustomNetworkManager.Modded. {exception.Message}");
        }
    }
}
