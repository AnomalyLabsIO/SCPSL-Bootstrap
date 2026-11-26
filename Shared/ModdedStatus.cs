using System.Reflection;
using System.Runtime.InteropServices;

namespace SCPSL.Bootstrap;

internal static unsafe class ModdedStatus
{
    private const string ClassName = "CustomNetworkManager";
    private const string FieldName = "Modded";
    private const int Il2CppBoolean = 0x02;

    internal static bool Apply()
    {
        if (!OperatingSystem.IsWindows())
            return false;
        nint module = GetModuleHandleW("GameAssembly.dll");
        if (module == 0)
            return false;

        var getDomain = (delegate* unmanaged[Cdecl]<nint>) NativeLibrary.GetExport(module, "il2cpp_domain_get");
        var getAssemblies = (delegate* unmanaged[Cdecl]<nint, nuint*, nint*>) NativeLibrary.GetExport(module, "il2cpp_domain_get_assemblies");
        nint domain = getDomain();
        if (domain == 0)
            throw new InvalidOperationException("The IL2CPP domain has not initialized.");

        nuint assemblyCount = 0;
        nint* assemblies = getAssemblies(domain, &assemblyCount);
        if (assemblies == null || assemblyCount == 0)
            throw new InvalidOperationException("The IL2CPP domain has no loaded assemblies.");

        var (owner, field) = FindField(module, assemblies, assemblyCount);
        var initializeClass = (delegate* unmanaged[Cdecl]<nint, void>) NativeLibrary.GetExport(module, "il2cpp_runtime_class_init");
        var setStaticValue = (delegate* unmanaged[Cdecl]<nint, void*, void>) NativeLibrary.GetExport(module, "il2cpp_field_static_set_value");

        // The class's own initialization can set static defaults. Apply the mark after it runs.
        initializeClass(owner);
        byte enabled = 1;
        setStaticValue(field, &enabled);
        return true;
    }

    private static (nint Owner, nint Field) FindField(nint module, nint* assemblies, nuint count)
    {
        var getImage = (delegate* unmanaged[Cdecl]<nint, nint>) NativeLibrary.GetExport(module, "il2cpp_assembly_get_image");
        var findClass = (delegate* unmanaged[Cdecl]<nint, byte*, byte*, nint>) NativeLibrary.GetExport(module, "il2cpp_class_from_name");
        var findField = (delegate* unmanaged[Cdecl]<nint, byte*, nint>) NativeLibrary.GetExport(module, "il2cpp_class_get_field_from_name");
        var getOwner = (delegate* unmanaged[Cdecl]<nint, nint>) NativeLibrary.GetExport(module, "il2cpp_field_get_parent");
        var getFlags = (delegate* unmanaged[Cdecl]<nint, FieldAttributes>) NativeLibrary.GetExport(module, "il2cpp_field_get_flags");
        var getFieldType = (delegate* unmanaged[Cdecl]<nint, nint>) NativeLibrary.GetExport(module, "il2cpp_field_get_type");
        var getTypeKind = (delegate* unmanaged[Cdecl]<nint, int>) NativeLibrary.GetExport(module, "il2cpp_type_get_type");

        // The native type is in the global namespace in both builds. Its assembly can change.
        nint owner = 0;
        nint field = 0;
        fixed (byte* namespaceName = "\0"u8, className = "CustomNetworkManager\0"u8, fieldName = "Modded\0"u8)
        {
            for (nuint i = 0; i < count; i++)
            {
                nint image = assemblies[i] == 0 ? 0 : getImage(assemblies[i]);
                if (image == 0)
                    continue;

                nint candidateOwner = findClass(image, namespaceName, className);
                if (candidateOwner == 0)
                    continue;

                nint candidate = findField(candidateOwner, fieldName);
                if (candidate == 0 || getOwner(candidate) != candidateOwner)
                    continue;

                const FieldAttributes relevantFlags = FieldAttributes.Static | FieldAttributes.InitOnly | FieldAttributes.Literal;
                if ((getFlags(candidate) & relevantFlags) != FieldAttributes.Static)
                    continue;

                nint type = getFieldType(candidate);
                if (type == 0 || getTypeKind(type) != Il2CppBoolean)
                    continue;

                if (field != 0 && field != candidate)
                    throw new AmbiguousMatchException($"Multiple IL2CPP fields match {ClassName}.{FieldName}.");

                owner = candidateOwner;
                field = candidate;
            }
        }

        if (field == 0)
            throw new MissingFieldException(ClassName, FieldName);

        return (owner, field);
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern nint GetModuleHandleW(string moduleName);
}
