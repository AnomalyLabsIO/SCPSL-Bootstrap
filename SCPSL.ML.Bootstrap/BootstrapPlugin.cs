using MelonLoader;
using SCPSL.Bootstrap;
using SCPSL.ML.Bootstrap;

[assembly: MelonInfo(typeof(BootstrapPlugin), "SCPSL.ML.Bootstrap", "1.0.0", "SCPSL-ModLaunch contributors")]
[assembly: MelonGame("Northwood", "SCPSL")]

namespace SCPSL.ML.Bootstrap;

public sealed class BootstrapPlugin : MelonPlugin
{
    public override void OnPreInitialization()
    {
        try
        {
            GameVersionRepair.Apply();
        }
        catch (Exception exception)
        {
            LoggerInstance.Warning($"Could not read the SCP:SL game version from PlayerSettings. {exception.Message}");
        }

        try
        {
            if (ModdedStatus.Apply())
                LoggerInstance.Msg("Marked SCP:SL as modded.");
        }
        catch (Exception exception)
        {
            LoggerInstance.Warning($"Could not mark SCP:SL as modded. {exception.Message}");
        }
    }

    public override void OnApplicationQuit() => RepairShutdown();

    public override void OnDeinitializeMelon() => RepairShutdown();

    private void RepairShutdown()
    {
        try
        {
            if (ShutdownRepair.Apply())
                LoggerInstance.Msg("Restored UnityPlayer's Windows CloseHandle import for shutdown.");
        }
        catch (Exception exception)
        {
            LoggerInstance.Warning($"Could not restore UnityPlayer's CloseHandle import. {exception.Message}");
        }
    }
}
