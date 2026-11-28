# SCPSL Bootstrap
Apply framework specific, runtime patches to SCP:SL when using MelonLoader or BepInEx.

- Target Game Version: `15.0.0 private-beta (Megapatch III)` [Game](https://store.steampowered.com/app/700330/SCP_Secret_Laboratory/) (Branch: `private-beta`, free access)
- MelonLoader Version: `0.7.4-ci.2677+` [Source revision](https://github.com/LavaGang/MelonLoader/actions/workflows/build.yml?query=branch%3Aalpha-development+is%3Asuccess)
- BepInEx Version: `6.0.0-be.793+` [Bleeding Edge](https://builds.bepinex.dev/projects/bepinex_be/793/BepInEx-Unity.IL2CPP-win-x64-6.0.0-be.793%2Bdbc82f0.zip)
- SCPSL-ModPatch Version: `3.1.0` [Releases](https://github.com/AnomalyLabsIO/SCPSL-ModPatch/releases/latest)

In MP3, the game moved to a newer version of Unity that doesn't have stable modding support yet.
The versions above load the new game version, but introduce a few bugs specific to SCP:SL.
This project provides a bootstrapper for the two supported plugin frameworks, MelonLoader and BepInEx, to apply runtime patches that restore the game's expected behavior.


| DLL | Install path | Repairs |
| --- | --- | --- |
| `SCPSL.ML.Bootstrap.dll` | `Plugins` | - Recovers the SCP:SL game version from Unity PlayerSettings <br> - Restores the known MelonLoader alpha's console import on shutdown. <br> [SCPSL-ModLaunch](https://github.com/AnomalyLabsIO/SCPSL-ModLaunch) packages and installs this plugin. |
| `SCPSL.BIE.Bootstrap.dll` | `BepInEx/patchers` | - Rebuilds the generated interop cache when it detects Unity assemblies with orphaned nested types. <br> - It uses the existing BepInEx Cpp2IL configuration and replaces the DLLs together with their matching lookup databases. |

Place the appropriate bootstrap DLL in its Install path before starting the game. The bootstrapper will apply its repairs before the game starts then gets out of the way.

## What this resolves

### MelonLoader
- Game version detected as `UNKNOWN`
- Error on shutdown causing game to hang and not return to the desktop.
### BepInEx
- Broken Unity interop assembly prevents BepInEx from loading plugins.

## New Issue?
Let me know in an issue or on the Discord and I'll try to add it to the bootstrapper. Include the MelonLoader/BepInEx version, game version, as well as a copy of the mod loader and game logs.