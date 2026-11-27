using System;
using System.Buffers.Binary;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace SCPSL.ML.Bootstrap;

internal static unsafe class ShutdownRepair
{
    // Stock MelonLoader 0.7.4.2673 and 0.7.4.2677 win-x64 share these NativeAOT
    // RVAs and code signatures for the thunk dispatcher, delegate entry and close hook.
    private const string BootstrapSha256 = "09F02200AAF2C871C3C4B66D134A1D545E68DD68716B20A1CCF61674AA301981";
    private const string PreviousBootstrapSha256 = "CAFCA9BBD0EAF75FD35009524F6E5C9676E4C6A10C7FB1A908B09A55D3592E26";
    private const int ThunkDispatchRva = 0x365C70;
    private const int CloseHandleDelegateRva = 0x2CF5C0;
    private const int CloseHandleHookRva = 0x6DC0;
    private const uint PageReadWrite = 0x04;
    private static readonly byte[] ThunkDispatchCode = Convert.FromHexString(
        "48894C24088B0D15183A00654C8B1C2558000000498B04CB4D8B1AB9200100004C891C08488B4C2408498B420848FFE0");
    private static readonly byte[] CloseHandleDelegateCode = Convert.FromHexString(
        "5756534883EC3033C0488944242048894424288BD9488D4C2420E851600900E8");
    private static readonly byte[] CloseHandleHookCode = Convert.FromHexString(
        "5541574156415541545756534883EC58488DAC24900000008BD9488B35B7236D");
    private static readonly object RepairLock = new();

    internal static bool Apply()
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            return false;
        string? gameDirectory = Path.GetDirectoryName(Environment.ProcessPath);
        if (gameDirectory is null)
            return false;

        lock (RepairLock)
        {
            if (!GetModuleHandleExW(0, Path.Combine(gameDirectory, "UnityPlayer.dll"), out nint player))
                return false;

            try
            {
                nint kernel = GetModuleHandleW("kernel32.dll");
                nint original = kernel == 0 ? 0 : GetProcAddress(kernel, "CloseHandle");
                if (original == 0)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not resolve Windows CloseHandle.");

                nint slot = FindCloseHandleImport(GetImage(player));
                if (slot == 0)
                    return false;
                if (!TryRead(slot, out nint installed))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read UnityPlayer's CloseHandle import.");
                if (installed == original)
                    return false;

                string bootstrapPath = Path.Combine(gameDirectory, "winhttp.dll");
                if (!GetModuleHandleExW(0, bootstrapPath, out nint bootstrap))
                    return false;

                try
                {
                    return IsOwnedHook(bootstrapPath, bootstrap, installed) &&
                        RestoreImport(slot, installed, original);
                }
                finally
                {
                    FreeLibrary(bootstrap);
                }
            }
            finally
            {
                FreeLibrary(player);
            }
        }
    }

    private static nint FindCloseHandleImport(ModuleImage image)
    {
        const uint descriptorSize = 20;
        const uint pointerSize = sizeof(long);
        const ulong importByOrdinal = 1UL << 63;
        Span<byte> dosHeader = stackalloc byte[64];
        if (!image.TryRead(0, dosHeader) || BinaryPrimitives.ReadUInt16LittleEndian(dosHeader) != 0x5A4D)
            return 0;

        uint peOffset = BinaryPrimitives.ReadUInt32LittleEndian(dosHeader[60..]);
        Span<byte> peHeader = stackalloc byte[152];
        if (!image.TryRead(peOffset, peHeader) ||
            BinaryPrimitives.ReadUInt32LittleEndian(peHeader) != 0x00004550 ||
            BinaryPrimitives.ReadUInt16LittleEndian(peHeader[4..]) != 0x8664 ||
            BinaryPrimitives.ReadUInt16LittleEndian(peHeader[20..]) < 128 ||
            BinaryPrimitives.ReadUInt16LittleEndian(peHeader[24..]) != 0x020B ||
            BinaryPrimitives.ReadUInt32LittleEndian(peHeader[132..]) < 2)
            return 0;

        uint importRva = BinaryPrimitives.ReadUInt32LittleEndian(peHeader[144..]);
        uint importSize = BinaryPrimitives.ReadUInt32LittleEndian(peHeader[148..]);
        if (importRva == 0 || !image.Contains(importRva, importSize))
            return 0;

        Span<byte> descriptor = stackalloc byte[(int)descriptorSize];
        for (uint i = 0; i < importSize / descriptorSize; i++)
        {
            if (!image.TryRead(importRva + i * descriptorSize, descriptor))
                return 0;
            uint names = BinaryPrimitives.ReadUInt32LittleEndian(descriptor);
            uint library = BinaryPrimitives.ReadUInt32LittleEndian(descriptor[12..]);
            uint imports = BinaryPrimitives.ReadUInt32LittleEndian(descriptor[16..]);
            if (library == 0)
                break;
            if (!NameEquals(image, library, "KERNEL32.dll", StringComparison.OrdinalIgnoreCase))
                continue;
            if (names == 0 || imports == 0 || imports % pointerSize != 0 ||
                !image.Contains(names, pointerSize) || !image.Contains(imports, pointerSize))
                return 0;

            uint count = Math.Min(image.Size - names, image.Size - imports) / pointerSize;
            for (uint j = 0; j < count; j++)
            {
                if (!TryRead(image.Address(names + j * pointerSize), out ulong value) || value == 0)
                    break;
                if ((value & importByOrdinal) == 0 && value <= uint.MaxValue - 2 &&
                    NameEquals(image, (uint)value + 2, "CloseHandle", StringComparison.Ordinal))
                    return image.Address(imports + j * pointerSize);
            }
        }

        return 0;
    }

    private static bool IsOwnedHook(string bootstrapPath, nint bootstrap, nint installed)
    {
        // NativeAOT executable slot: mov r10, <data slot>; jmp [r10 + disp32].
        Span<byte> stub = stackalloc byte[17];
        if (!TryReadBytes(installed, stub) ||
            stub[0] != 0x49 || stub[1] != 0xBA ||
            stub[10] != 0x41 || stub[11] != 0xFF || stub[12] != 0xA2)
            return false;

        nint data = (nint)BinaryPrimitives.ReadInt64LittleEndian(stub[2..]);
        int displacement = BinaryPrimitives.ReadInt32LittleEndian(stub[13..]);
        if (!TryRead(data + displacement, out nint dispatcher) ||
            dispatcher != bootstrap + ThunkDispatchRva ||
            !TryRead(data, out nint context) || context == 0 ||
            !TryRead(data + sizeof(long), out nint entry) || entry != bootstrap + CloseHandleDelegateRva ||
            !TryRead(context + sizeof(long), out nint target) || target != bootstrap + CloseHandleHookRva ||
            !MatchesCode(dispatcher, ThunkDispatchCode) ||
            !MatchesCode(entry, CloseHandleDelegateCode) ||
            !MatchesCode(target, CloseHandleHookCode))
            return false;

        using var file = File.OpenRead(bootstrapPath);
        using var sha256 = SHA256.Create();
        string hash = Convert.ToHexString(sha256.ComputeHash(file));
        return hash is BootstrapSha256 or PreviousBootstrapSha256;
    }

    private static bool RestoreImport(nint slot, nint expected, nint original)
    {
        if (!VirtualProtect(slot, (nuint)sizeof(nint), PageReadWrite, out uint oldProtection))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not make UnityPlayer's CloseHandle import writable.");

        try
        {
            return Interlocked.CompareExchange(ref *(nint*)slot, original, expected) == expected;
        }
        finally
        {
            if (!VirtualProtect(slot, (nuint)sizeof(nint), oldProtection, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not restore protection on UnityPlayer's CloseHandle import.");
        }
    }

    private static bool NameEquals(ModuleImage image, uint rva, string name, StringComparison comparison)
    {
        Span<byte> bytes = stackalloc byte[name.Length + 1];
        return image.TryRead(rva, bytes) && bytes[^1] == 0 &&
            string.Equals(Encoding.ASCII.GetString(bytes[..^1]), name, comparison);
    }

    private static bool MatchesCode(nint address, ReadOnlySpan<byte> expected)
    {
        Span<byte> bytes = stackalloc byte[expected.Length];
        return TryReadBytes(address, bytes) && bytes.SequenceEqual(expected);
    }

    private static ModuleImage GetImage(nint module)
    {
        if (!K32GetModuleInformation(GetCurrentProcess(), module, out var information, (uint)sizeof(ModuleInfo)))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read the UnityPlayer image bounds.");

        return new ModuleImage(information.BaseAddress, information.ImageSize);
    }

    private static bool TryRead<T>(nint address, out T value) where T : unmanaged
    {
        T copy = default;
        bool success = ReadProcessMemory(GetCurrentProcess(), address, &copy, (nuint)sizeof(T), out nuint read);
        value = copy;
        return success && read == (nuint)sizeof(T);
    }

    private static bool TryReadBytes(nint address, Span<byte> bytes)
    {
        fixed (byte* buffer = bytes)
            return ReadProcessMemory(GetCurrentProcess(), address, buffer, (nuint)bytes.Length, out nuint read) &&
                read == (nuint)bytes.Length;
    }

    private readonly record struct ModuleImage(nint BaseAddress, uint Size)
    {
        internal bool Contains(uint offset, uint length) => offset <= Size && length <= Size - offset;

        internal nint Address(uint offset) => BaseAddress + (nint)offset;

        internal bool TryRead(uint offset, Span<byte> bytes) =>
            Contains(offset, (uint)bytes.Length) && TryReadBytes(Address(offset), bytes);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ModuleInfo
    {
        internal nint BaseAddress;
        internal uint ImageSize;
        internal nint EntryPoint;
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetModuleHandleExW(uint flags, string moduleName, out nint module);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint GetModuleHandleW(string moduleName);

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern nint GetProcAddress(nint module, string name);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeLibrary(nint module);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool K32GetModuleInformation(nint process, nint module, out ModuleInfo information, uint size);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(nint process, nint address, void* buffer, nuint size, out nuint read);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualProtect(nint address, nuint size, uint protection, out uint oldProtection);
}
