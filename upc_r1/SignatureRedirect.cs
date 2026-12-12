using DllShared;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace upc_r1;

internal static unsafe class SignatureRedirect
{
    private const string WintrustDll = "WINTRUST.dll";
    private const string WinVerifyTrustName = "WinVerifyTrust";
    private const string Crypt32Dll = "CRYPT32.dll";
    private const string CryptQueryObjectName = "CryptQueryObject";

    private const uint PAGE_READWRITE = 0x04;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint CERT_QUERY_OBJECT_FILE = 1;
    private const uint GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS = 0x4;
    private const uint TH32CS_SNAPMODULE = 0x8;

    private static delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, int> realWinVerifyTrust;
    private static delegate* unmanaged[Stdcall]<uint, IntPtr, uint, uint, uint, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, int> realCryptQueryObject;

    private static IntPtr redirectedPath;

    private static int PtrSize => IntPtr.Size;
    private static int UnionChoiceOffset => PtrSize == 8 ? 32 : 20;
    private static int PFileOffset => PtrSize == 8 ? 40 : 24;
    private static int StateActionOffset => PtrSize == 8 ? 48 : 28;
    private static int HWVTStateDataOffset => PtrSize == 8 ? 56 : 32;
    private static int TrustDataSize => PtrSize == 8 ? 88 : 52;
    private static int FileInfoSize => PtrSize == 8 ? 32 : 16;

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

        IntPtr wintrust = LoadLibraryW(WintrustDll);
        IntPtr crypt32 = LoadLibraryW(Crypt32Dll);
        if (wintrust == IntPtr.Zero || crypt32 == IntPtr.Zero)
        {
            Log.Warning("[{Function}] cannot load wintrust/crypt32, redirect disabled", nameof(SignatureRedirect.Install));
            return;
        }
        realWinVerifyTrust = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, int>)GetProcAddress(wintrust, WinVerifyTrustName).ToPointer();
        realCryptQueryObject = (delegate* unmanaged[Stdcall]<uint, IntPtr, uint, uint, uint, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, int>)GetProcAddress(crypt32, CryptQueryObjectName).ToPointer();
        if (realWinVerifyTrust == null || realCryptQueryObject == null)
        {
            Log.Warning("[{Function}] WinVerifyTrust or CryptQueryObject not found, redirect disabled", nameof(SignatureRedirect.Install));
            return;
        }

        redirectedPath = Marshal.StringToHGlobalUni(path);

        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, int>)&HookWinVerifyTrust, out IntPtr ownModule);
        IntPtr winVerifyTrustHook = (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, int>)&HookWinVerifyTrust;
        IntPtr cryptQueryObjectHook = (IntPtr)(delegate* unmanaged[Stdcall]<uint, IntPtr, uint, uint, uint, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, IntPtr, int>)&HookCryptQueryObject;
        int patched = 0;
        int copies = 0;
        List<IntPtr> modules = ModulesInGameDirectory(ownModule);
        Log.Information("[{Function}] {Count} module(s) found in game directory {Directory}",
            nameof(SignatureRedirect.Install), modules.Count, Path.GetDirectoryName(Environment.ProcessPath));
        foreach (IntPtr module in modules)
        {
            previousTarget = IntPtr.Zero;
            patched += PatchImport(module, WintrustDll, WinVerifyTrustName, winVerifyTrustHook);
            copies += ReplaceStoredPointers(module, previousTarget, winVerifyTrustHook);
            previousTarget = IntPtr.Zero;
            patched += PatchImport(module, Crypt32Dll, CryptQueryObjectName, cryptQueryObjectHook);
            copies += ReplaceStoredPointers(module, previousTarget, cryptQueryObjectHook);
        }

        Log.Information("[{Function}] {Patched} signature import(s) and {Copies} stored copie(s) redirected to {Path}",
            nameof(SignatureRedirect.Install), patched, copies, path);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookWinVerifyTrust(IntPtr hwnd, IntPtr actionId, IntPtr data)
    {
        try
        {
            if (data != IntPtr.Zero
                && (uint)Marshal.ReadInt32(data, UnionChoiceOffset) == WTD_CHOICE_FILE
                && (uint)Marshal.ReadInt32(data, StateActionOffset) != WTD_STATEACTION_CLOSE
                && Marshal.ReadIntPtr(data, PFileOffset) != IntPtr.Zero)
            {
                return VerifySignedLoader(hwnd, actionId, data);
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[{Function}] hook failed, falling back to real WinVerifyTrust: {Message}",
                nameof(HookWinVerifyTrust), ex.Message);
        }
        return realWinVerifyTrust(hwnd, actionId, data);
    }

    private static int VerifySignedLoader(IntPtr hwnd, IntPtr actionId, IntPtr data)
    {
        int dataLength = Clamp(Marshal.ReadInt32(data), TrustDataSize);
        IntPtr dataCopy = Marshal.AllocHGlobal(dataLength);
        IntPtr file = Marshal.ReadIntPtr(data, PFileOffset);
        int fileLength = Clamp(Marshal.ReadInt32(file), FileInfoSize);
        IntPtr fileCopy = Marshal.AllocHGlobal(fileLength);
        try
        {
            Buffer.MemoryCopy((void*)data, (void*)dataCopy, dataLength, dataLength);
            Buffer.MemoryCopy((void*)file, (void*)fileCopy, fileLength, fileLength);
            Marshal.WriteIntPtr(fileCopy, PtrSize, redirectedPath);
            Marshal.WriteIntPtr(dataCopy, PFileOffset, fileCopy);

            int result = realWinVerifyTrust(hwnd, actionId, dataCopy);

            // The caller closes the verification state later with its own struct.
            if (dataLength >= HWVTStateDataOffset + PtrSize)
                Marshal.WriteIntPtr(data, HWVTStateDataOffset, Marshal.ReadIntPtr(dataCopy, HWVTStateDataOffset));
            Log.Information("[SignatureRedirect] WinVerifyTrust {Original} redirected to {Redirected}, result 0x{Result:X8}",
                Marshal.PtrToStringUni(Marshal.ReadIntPtr(file, PtrSize)), Marshal.PtrToStringUni(redirectedPath), (uint)result);
            return result;
        }
        finally
        {
            Marshal.FreeHGlobal(fileCopy);
            Marshal.FreeHGlobal(dataCopy);
        }
    }

    private static int Clamp(int declaredSize, int fullSize)
    {

        return declaredSize >= 4 && declaredSize <= fullSize ? declaredSize : fullSize;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookCryptQueryObject(uint dwObjectType, IntPtr pvObject, uint dwExpectedContentTypeFlags,
        uint dwExpectedFormatTypeFlags, uint dwFlags, IntPtr pdwMsgAndCertEncodingType, IntPtr pdwContentType,
        IntPtr pdwFormatType, IntPtr phCertStore, IntPtr phMsg, IntPtr ppvContext)
    {
        if (dwObjectType == CERT_QUERY_OBJECT_FILE && redirectedPath != IntPtr.Zero)
        {
            Log.Information("[SignatureRedirect] CryptQueryObject {Original} redirected to {Redirected}",
                Marshal.PtrToStringUni(pvObject), Marshal.PtrToStringUni(redirectedPath));
            pvObject = redirectedPath;
        }

        return realCryptQueryObject(dwObjectType, pvObject, dwExpectedContentTypeFlags, dwExpectedFormatTypeFlags,
            dwFlags, pdwMsgAndCertEncodingType, pdwContentType, pdwFormatType, phCertStore, phMsg, ppvContext);
    }

    private static int PatchImport(IntPtr module, string dllName, string functionName, IntPtr hook)
    {
        byte* baseAddress = (byte*)module;
        if (baseAddress == null || *(ushort*)baseAddress != 0x5A4D)
            return 0;
        byte* ntHeader = baseAddress + *(int*)(baseAddress + 0x3C);
        if (*(uint*)ntHeader != 0x00004550)
            return 0;

        byte* optionalHeader = ntHeader + 24;
        bool is64 = PtrSize == 8;
        uint* dataDirectory = (uint*)(optionalHeader + (is64 ? 112 : 96));
        uint importRva = dataDirectory[2];      // IMAGE_DIRECTORY_ENTRY_IMPORT
        uint importSize = dataDirectory[3];
        if (importRva == 0 || importSize == 0)
            return 0;

        ulong ordinalFlag = PtrSize == 8 ? 0x8000000000000000UL : 0x80000000UL;
        int patched = 0;
        byte* descriptor = baseAddress + importRva;
        for (; descriptor + 20 <= baseAddress + importRva + importSize; descriptor += 20)
        {
            uint lookupRva = *(uint*)(descriptor + 0);      // OriginalFirstThunk
            uint nameRva = *(uint*)(descriptor + 12);
            uint firstThunk = *(uint*)(descriptor + 16);
            if (nameRva == 0 || firstThunk == 0)
                break;
            if (!string.Equals(Marshal.PtrToStringAnsi((IntPtr)(baseAddress + nameRva)), dllName, StringComparison.OrdinalIgnoreCase))
                continue;
            if (lookupRva == 0)
                continue;   // names are gone after binding, nothing to match against

            byte* lookup = baseAddress + lookupRva;
            byte* addressTable = baseAddress + firstThunk;
            for (int index = 0; ; index++)
            {
                byte* entry = lookup + index * PtrSize;
                ulong value = PtrSize == 8 ? *(ulong*)entry : *(uint*)entry;
                if (value == 0)
                    break;
                if ((value & ordinalFlag) != 0)
                    continue;
                string? name = Marshal.PtrToStringAnsi((IntPtr)(baseAddress + (uint)value + 2));
                if (name != functionName)
                    continue;

                IntPtr slot = (IntPtr)(addressTable + index * PtrSize);
                if (Marshal.ReadIntPtr(slot) == hook)
                    continue;
                if (VirtualProtect(slot, (nuint)PtrSize, PAGE_READWRITE, out uint oldProtect) == 0)
                    continue;
                previousTarget = Marshal.ReadIntPtr(slot);
                Marshal.WriteIntPtr(slot, hook);
                VirtualProtect(slot, (nuint)PtrSize, oldProtect, out _);
                patched++;
            }
        }
        return patched;
    }

    // Address an import table entry held right before it was replaced.
    private static IntPtr previousTarget;

    private static int ReplaceStoredPointers(IntPtr module, IntPtr target, IntPtr hook)
    {
        const uint MEM_COMMIT = 0x1000;
        const uint PAGE_GUARD = 0x100;
        const uint PAGE_NOACCESS = 0x01;
        const uint Readable = 0xEE;   // read or copy-on-write access, with or without execution

        if (target == IntPtr.Zero || target == hook)
            return 0;
        int regionSizeOffset = PtrSize == 8 ? 24 : 12;
        int stateOffset = PtrSize == 8 ? 32 : 16;
        int protectOffset = PtrSize == 8 ? 36 : 20;
        int informationSize = PtrSize == 8 ? 48 : 28;

        long start = module.ToInt64();
        long end = start + SizeOfImage(module);
        int replaced = 0;
        IntPtr information = Marshal.AllocHGlobal(informationSize);
        try
        {
            for (long address = start; address < end;)
            {
                if (VirtualQuery((IntPtr)address, information, (nuint)informationSize) == 0)
                    break;
                long regionStart = Marshal.ReadIntPtr(information, 0).ToInt64();
                long regionEnd = regionStart + Marshal.ReadIntPtr(information, regionSizeOffset).ToInt64();
                uint state = (uint)Marshal.ReadInt32(information, stateOffset);
                uint protect = (uint)Marshal.ReadInt32(information, protectOffset);
                if (state == MEM_COMMIT && (protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0 && (protect & Readable) != 0)
                    replaced += ReplacePointersInRange(Math.Max(regionStart, start), Math.Min(regionEnd, end), target, hook);
                if (regionEnd <= address)
                    break;
                address = regionEnd;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(information);
        }
        return replaced;
    }

    private static int ReplacePointersInRange(long from, long to, IntPtr target, IntPtr hook)
    {
        int replaced = 0;
        for (long address = (from + PtrSize - 1) & ~(long)(PtrSize - 1); address + PtrSize <= to; address += PtrSize)
        {
            if (*(IntPtr*)address != target)
                continue;
            if (VirtualProtect((IntPtr)address, (nuint)PtrSize, PAGE_READWRITE, out uint oldProtect) == 0)
                continue;
            *(IntPtr*)address = hook;
            VirtualProtect((IntPtr)address, (nuint)PtrSize, oldProtect, out _);
            replaced++;
        }
        return replaced;
    }

    private static int SizeOfImage(IntPtr module)
    {
        byte* baseAddress = (byte*)module;
        byte* ntHeader = baseAddress + *(int*)(baseAddress + 0x3C);
        return (int)*(uint*)(ntHeader + 24 + 56);
    }

    private static List<IntPtr> ModulesInGameDirectory(IntPtr ownModule)
    {
        List<IntPtr> modules = [];
        string? gameDirectory = Path.GetDirectoryName(Environment.ProcessPath);
        if (gameDirectory == null)
            return modules;

        const int ModuleOffset = 40;         // hModule
        const int ModuleOffset32 = 28;

        int entrySize = PtrSize == 8 ? 1080 : 1064;   // sizeof(MODULEENTRY32W)
        int exePathOffset = PtrSize == 8 ? 560 : 544;
        IntPtr entry = Marshal.AllocHGlobal(entrySize);
        IntPtr snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
        try
        {
            Marshal.WriteInt32(entry, 0, entrySize);
            if (snapshot == (IntPtr)(-1))
                return modules;
            for (int more = Module32FirstW(snapshot, entry); more != 0; more = Module32NextW(snapshot, entry))
            {
                IntPtr hModule = Marshal.ReadIntPtr(entry, PtrSize == 8 ? ModuleOffset : ModuleOffset32);
                string path = Marshal.PtrToStringUni(entry + exePathOffset) ?? string.Empty;
                Log.Verbose("[SignatureRedirect] module {Module}", path);
                if (hModule == ownModule)
                    continue;
                if (string.Equals(Path.GetDirectoryName(path), gameDirectory, StringComparison.OrdinalIgnoreCase))
                    modules.Add(hModule);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(entry);
            if (snapshot != (IntPtr)(-1))
                CloseHandle(snapshot);
        }
        return modules;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadLibraryW(string fileName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr module, string functionName);

    [DllImport("kernel32.dll")]
    private static extern int GetModuleHandleExW(uint flags, IntPtr moduleName, out IntPtr module);

    [DllImport("kernel32.dll")]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll")]
    private static extern int Module32FirstW(IntPtr snapshot, IntPtr entry);

    [DllImport("kernel32.dll")]
    private static extern int Module32NextW(IntPtr snapshot, IntPtr entry);

    [DllImport("kernel32.dll")]
    private static extern int CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern int VirtualProtect(IntPtr address, nuint size, uint newProtect, out uint oldProtect);

    [DllImport("kernel32.dll")]
    private static extern nuint VirtualQuery(IntPtr address, IntPtr buffer, nuint length);
}
