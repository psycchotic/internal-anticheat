#include "ImportTableHooks.h"

static bool IsForwardedExport(HMODULE module, FARPROC proc)
{
    auto dos = (PIMAGE_DOS_HEADER)module;
    auto nt = (PIMAGE_NT_HEADERS)((BYTE*)module + dos->e_lfanew);

    auto& exportDir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

    if (!exportDir.VirtualAddress)
        return false;

    auto exportStart = (BYTE*)module + exportDir.VirtualAddress;
    auto exportEnd = exportStart + exportDir.Size;

    return ((BYTE*)proc >= exportStart &&
        (BYTE*)proc < exportEnd);
}

static bool ResolveForwardedExport(
    HMODULE module,
    const char* funcName,
    FARPROC& out)
{
    FARPROC forward = GetProcAddress(module, funcName);
    if (!forward)
        return false;

    // forwarded exports return pointer inside export directory
    char forwardStr[256] = { 0 };
    strcpy_s(forwardStr, (const char*)forward);

    // MODULE.FunctionNameHereA
    char* dot = strchr(forwardStr, '.');
    if (!dot)
        return false;

    *dot = '\0';

    const char* forwardModule = forwardStr;
    const char* forwardFunc = dot + 1;

    HMODULE newModule =
        GetModuleHandleA(forwardModule);

    if (!newModule)
        newModule = LoadLibraryA(forwardModule);

    if (!newModule)
        return false;

    out = GetProcAddress(newModule, forwardFunc);
    return out != nullptr;
}

void ac::IATHookDetector::OnScan()
{
    HMODULE hModule = GetModuleHandle(nullptr);

    auto dos = (PIMAGE_DOS_HEADER)hModule;
    auto nt = (PIMAGE_NT_HEADERS)((BYTE*)hModule + dos->e_lfanew);

    auto& importDir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (!importDir.VirtualAddress)
        return;

    auto importDesc = (PIMAGE_IMPORT_DESCRIPTOR)
        ((BYTE*)hModule + importDir.VirtualAddress);

    while (importDesc->Name)
    {
        const char* moduleName =
            (const char*)((BYTE*)hModule + importDesc->Name);

        HMODULE importedModule = GetModuleHandleA(moduleName);
        if (!importedModule)
        {
            importDesc++;
            continue;
        }

        auto thunk = (PIMAGE_THUNK_DATA)
            ((BYTE*)hModule + importDesc->FirstThunk);

        auto origThunk = (PIMAGE_THUNK_DATA)
            ((BYTE*)hModule + importDesc->OriginalFirstThunk);

        if (!origThunk)
        {
            importDesc++;
            continue;
        }

        while (origThunk->u1.AddressOfData)
        {
            if (IMAGE_SNAP_BY_ORDINAL(origThunk->u1.Ordinal))
            {
                FARPROC expected =
                    GetProcAddress(importedModule,
                        (LPCSTR)IMAGE_ORDINAL(origThunk->u1.Ordinal));

                FARPROC actual =
                    (FARPROC)thunk->u1.Function;

                if (expected && actual != expected)
                {
                    // ordinal hook
                    //std::cout << "IAT hook detected: "
                    //    << moduleName << std::endl;

                    Detect(ac::DetectionCode::IMPORT_TABLE_MODIFICATION);
                }
            }
            else
            {
                auto importByName = (PIMAGE_IMPORT_BY_NAME)
                    ((BYTE*)hModule + origThunk->u1.AddressOfData);

                const char* funcName =
                    (const char*)importByName->Name;

                FARPROC expected =
                    GetProcAddress(importedModule, funcName);

                if (!expected)
                {
                    origThunk++;
                    thunk++;
                    continue;
                }

                // Handle forwarded exports
                if (IsForwardedExport(importedModule, expected))
                {
                    FARPROC resolved = nullptr;
                    if (ResolveForwardedExport(importedModule, funcName, resolved))
                        expected = resolved;
                }

                FARPROC actual =
                    (FARPROC)thunk->u1.Function;

                if (actual != expected)
                {
                    /*std::cout << "IAT hook detected: "
                        << moduleName << " -> "
                        << funcName << std::endl; */
                    Detect(ac::DetectionCode::IMPORT_TABLE_MODIFICATION);
                }
            }

            origThunk++;
            thunk++;
        }

        importDesc++;
    }
}

