#include "ModuleUtils.h"

bool ac::IsAddressInModule(void* ptr, HMODULE module)
{
    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);

    unsigned char* pAddr = (unsigned char*)sysInfo.lpMinimumApplicationAddress;
    unsigned char* pMaxAddr = (unsigned char*)sysInfo.lpMaximumApplicationAddress;

    return (unsigned char*)ptr >= pAddr && (unsigned char*)ptr < pMaxAddr;
}

bool ac::IsAddressInCurrentModule(void* ptr)
{

    HMODULE hModule = GetModuleHandle(NULL); 
    if (hModule == NULL) {
        return false;
    }

    MODULEINFO mi = { 0 };
    if (!GetModuleInformation(GetCurrentProcess(), hModule, &mi, sizeof(mi))) {
        return false;
    }

    PVOID baseAddress = mi.lpBaseOfDll;
    SIZE_T moduleSize = mi.SizeOfImage;
    PVOID endAddress = static_cast<PBYTE>(baseAddress) + moduleSize;

    return (ptr >= baseAddress && ptr < endAddress);
}

void ac::ScanThreads(const std::function<void(const THREADENTRY32&)>& callback)
{
    static DWORD sCurrProcId = GetCurrentProcessId();
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te32;
    te32.dwSize = sizeof(THREADENTRY32);

    if (Thread32First(hSnap, &te32)) {
        do {
            if (te32.th32OwnerProcessID == sCurrProcId) {
                callback(te32);
            }
        } while (Thread32Next(hSnap, &te32));
    }
    CloseHandle(hSnap);
}

void ac::ScanModules(const std::function<void(const MODULEENTRY32&)>& callback)
{
    static DWORD sCurrProcId = GetCurrentProcessId();
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;

    MODULEENTRY32 me32;
    me32.dwSize = sizeof(MODULEENTRY32);

    if (Module32First(hSnap, &me32)) {
        do {
            callback(me32);
        } while (Module32Next(hSnap, &me32));
    }

    CloseHandle(hSnap);
}
