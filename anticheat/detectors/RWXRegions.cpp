#include "RWXRegions.h"

void ac::RWXScanner::OnScan()
{
    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);

    unsigned char* pAddr = (unsigned char*)sysInfo.lpMinimumApplicationAddress;
    unsigned char* pMaxAddr = (unsigned char*)sysInfo.lpMaximumApplicationAddress;

    MEMORY_BASIC_INFORMATION mbi;

    while (pAddr < pMaxAddr) {
        if (VirtualQuery(pAddr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            if (mbi.State == MEM_COMMIT &&
                (mbi.Protect & PAGE_EXECUTE_READWRITE)) {
                Detect(ac::DetectionCode::RWX_REGION_FOUND);
            }
            
            pAddr += mbi.RegionSize;
        }
        else {
            pAddr += sysInfo.dwPageSize;
        }
    }
}
