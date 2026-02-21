#include "DebuggerPresent.h"

void ac::DebuggerDetector::OnScan()
{
    PEB* peb = ac::GetCurrentPEB();
    if (peb->BeingDebugged == 0x01)
        Detect(ac::DetectionCode::BEING_DEBUGGED);
}

PEB* ac::GetCurrentPEB()
{
    // 64 bit
#ifdef _WIN64
    return (PEB*)__readgsqword(0x60);
#else
    // 32 bit
    return (PEB*)__readfsdword(0x30);
#endif
}
