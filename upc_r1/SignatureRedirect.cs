using DllShared;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace upc_r1;

internal static unsafe class SignatureRedirect
{
    private const string WintrustDll = "WINTRUST.dll";
    private const string Crypt32Dll = "CRYPT32.dll";
    private const string Kernel32Dll = "kernel32.dll";
    private const string CreateFileWName = "CreateFileW";
    private const string CreateFileAName = "CreateFileA";
    private const uint PAGE_READWRITE = 0x04;

    private static delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, uint, IntPtr, IntPtr> realCreateFileW;
    private static delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, uint, IntPtr, IntPtr> realCreateFileA;

    private static string ownModulePath = string.Empty;
    private static string signedLoaderPath = string.Empty;
    private static IntPtr redirectedPath;   // UTF-16 path kept for the process lifetime
    private static IntPtr redirectedPathA;  // ANSI copy of the same path

    public static void Install(string signedLoaderPath)
    {
        if (string.IsNullOrEmpty(signedLoaderPath) || redirectedPath != IntPtr.Zero)
            return;

        string? path = Path.IsPathRooted(signedLoaderPath)
            ? signedLoaderPath
            : Path.Combine(AOTHelper.CurrentPath, signedLoaderPath);
        path = Environment.ExpandEnvironmentVariables(path);
        if (!File.Exists(path))
        {
            Log.Warning("[{Function}] signed loader not found: {Path}", nameof(SignatureRedirect.Install), path);
            return;
        }

        IntPtr kernel32 = LoadLibraryW(Kernel32Dll);
        if (kernel32 == IntPtr.Zero)
        {
            Log.Warning("[{Function}] cannot load kernel32, redirect disabled", nameof(SignatureRedirect.Install));
            return;
        }
        realCreateFileW = (delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, uint, IntPtr, IntPtr>)GetProcAddress(kernel32, CreateFileWName).ToPointer();
        realCreateFileA = (delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, uint, IntPtr, IntPtr>)GetProcAddress(kernel32, CreateFileAName).ToPointer();
        if (realCreateFileW == null || realCreateFileA == null)
        {
            Log.Warning("[{Function}] CreateFileW or CreateFileA not found, redirect disabled", nameof(SignatureRedirect.Install));
            return;
        }

        GetModuleHandleExW(0x4, (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, uint, IntPtr, IntPtr>)&HookCreateFileW, out IntPtr ownModule);
        ownModulePath = ModulePath(ownModule);
        signedLoaderPath = path;
        redirectedPath = Marshal.StringToHGlobalUni(path);
        redirectedPathA = Marshal.StringToHGlobalAnsi(path);

        int patched = 0;
        foreach (string library in new[] { WintrustDll, Crypt32Dll })
        {
            IntPtr module = LoadLibraryW(library);
            if (module == IntPtr.Zero)
                continue;
            patched += PatchImport(module, CreateFileWName, (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, uint, IntPtr, IntPtr>)&HookCreateFileW);
            patched += PatchImport(module, CreateFileAName, (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr, uint, uint, IntPtr, IntPtr>)&HookCreateFileA);
        }

        Log.Information("[{Function}] {Patched} file import(s) redirected: {Own} -> {Path}",
            nameof(SignatureRedirect.Install), patched, ownModulePath, path);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static IntPtr HookCreateFileW(IntPtr fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile)
    {
        // Exceptions must not cross back into native code.
        try
        {
            string? path = fileName == IntPtr.Zero ? null : Marshal.PtrToStringUni(fileName);
            if (path != null && IsOwnModule(path))
            {
                Log.Information("[SignatureRedirect] CreateFileW {Original} redirected to {Redirected}", path, signedLoaderPath);
                fileName = redirectedPath;
            }
        }
        catch { }
        return realCreateFileW(fileName, desiredAccess, shareMode, securityAttributes, creationDisposition, flagsAndAttributes, templateFile);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static IntPtr HookCreateFileA(IntPtr fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile)
    {
        try
        {
            string? path = fileName == IntPtr.Zero ? null : Marshal.PtrToStringAnsi(fileName);
            if (path != null && IsOwnModule(path))
            {
                Log.Information("[SignatureRedirect] CreateFileA {Original} redirected to {Redirected}", path, signedLoaderPath);
                fileName = redirectedPathA;
            }
        }
        catch { }
        return realCreateFileA(fileName, desiredAccess, shareMode, securityAttributes, creationDisposition, flagsAndAttributes, templateFile);
    }

    private static bool IsOwnModule(string path)
    {
        string name = Path.GetFileName(ownModulePath);
        return string.Equals(path, ownModulePath, StringComparison.OrdinalIgnoreCase)
            || path.EndsWith("\\" + name, StringComparison.OrdinalIgnoreCase);
    }

    private static int PatchImport(IntPtr module, string functionName, IntPtr hook)
    {
        byte* baseAddress = (byte*)module;
        if (baseAddress == null || *(ushort*)baseAddress != 0x5A4D)
            return 0;
        byte* ntHeader = baseAddress + *(int*)(baseAddress + 0x3C);
        if (*(uint*)ntHeader != 0x00004550)
            return 0;

        byte* optionalHeader = ntHeader + 24;
        bool is64 = IntPtr.Size == 8;   // modules of a process always match the pointer size
        uint* dataDirectory = (uint*)(optionalHeader + (is64 ? 112 : 96));
        uint importRva = dataDirectory[2];      // IMAGE_DIRECTORY_ENTRY_IMPORT
        uint importSize = dataDirectory[3];
        if (importRva == 0 || importSize == 0)
            return 0;

        ulong ordinalFlag = is64 ? 0x8000000000000000UL : 0x80000000UL;
        int pointerSize = IntPtr.Size;
        int patched = 0;
        byte* descriptor = baseAddress + importRva;
        for (; descriptor + 20 <= baseAddress + importRva + importSize; descriptor += 20)
        {
            uint lookupRva = *(uint*)(descriptor + 0);      // OriginalFirstThunk
            uint nameRva = *(uint*)(descriptor + 12);
            uint firstThunk = *(uint*)(descriptor + 16);
            if (nameRva == 0 || firstThunk == 0)
                break;
            string? dllName = Marshal.PtrToStringAnsi((IntPtr)(baseAddress + nameRva));
            // CreateFile lives in kernel32 or in its API set contract.
            if (dllName == null || !(dllName.StartsWith("KERNEL32", StringComparison.OrdinalIgnoreCase)
                || dllName.StartsWith("api-ms-win-core-file-", StringComparison.OrdinalIgnoreCase)))
                continue;
            if (lookupRva == 0)
                continue;   // names are gone after binding, nothing to match against

            byte* lookup = baseAddress + lookupRva;
            byte* addressTable = baseAddress + firstThunk;
            for (int index = 0; ; index++)
            {
                ulong value = is64 ? *(ulong*)(lookup + index * pointerSize) : *(uint*)(lookup + index * pointerSize);
                if (value == 0)
                    break;
                if ((value & ordinalFlag) != 0)
                    continue;
                string? name = Marshal.PtrToStringAnsi((IntPtr)(baseAddress + (uint)value + 2));
                if (name != functionName)
                    continue;

                IntPtr slot = (IntPtr)(addressTable + index * pointerSize);
                if (Marshal.ReadIntPtr(slot) == hook)
                    continue;
                if (VirtualProtect(slot, (nuint)pointerSize, PAGE_READWRITE, out uint oldProtect) == 0)
                    continue;
                Marshal.WriteIntPtr(slot, hook);
                VirtualProtect(slot, (nuint)pointerSize, oldProtect, out _);
                patched++;
            }
        }
        return patched;
    }

    private static string ModulePath(IntPtr module)
    {
        IntPtr buffer = Marshal.AllocHGlobal(1040);
        try
        {
            int length = GetModuleFileNameW(module, buffer, 520);
            return Marshal.PtrToStringUni(buffer, length) ?? string.Empty;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadLibraryW(string fileName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr module, string functionName);

    [DllImport("kernel32.dll")]
    private static extern int GetModuleHandleExW(uint flags, IntPtr moduleName, out IntPtr module);

    [DllImport("kernel32.dll")]
    private static extern int GetModuleFileNameW(IntPtr module, IntPtr buffer, int size);

    [DllImport("kernel32.dll")]
    private static extern int VirtualProtect(IntPtr address, nuint size, uint newProtect, out uint oldProtect);
}
