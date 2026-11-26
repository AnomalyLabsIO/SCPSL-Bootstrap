
Place the SCPSL-ModLaunch checkout beside this repository for the MelonLoader references and the embedded Il2CppInterop generator. When using a different layout, pass "-p:ModLaunchRoot=C:\path\to\SCPSL-ModLaunch". Build both .NET 6 plugins from the Bootstrap repository root.

```powershell
dotnet build .\SCPSL.Bootstrap.sln -c Release
```

The BepInEx project uses the official build 793 preloader package. For an offline build, pass `"-p:BepInExCorePath=C:\path\to\BepInEx\core"` with the absolute path to an installed copy of that build's core DLLs.


Find each DLL in its project's `bin/Release/net6.0` directory. The BepInEx patcher targets the Unity IL2CPP preloader in `6.0.0-be.793` and reuses BepInEx's extracted Unity base libraries for repair. Its embedded generator comes from the [vendored Il2CppInterop source and build](../SCPSL-ModLaunch/vendor/Il2CppInterop/PROVENANCE.md).

