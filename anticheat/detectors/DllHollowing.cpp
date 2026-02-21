#include "DllHollowing.h"

static std::string HashBufferSHA256(const void* data, size_t size)
{
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;

    DWORD hashObjectSize = 0, dataSize = 0;
    DWORD hashLength = 0;

    std::vector<BYTE> hashObject;
    std::vector<BYTE> hash;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        return "";

    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&hashObjectSize, sizeof(DWORD), &dataSize, 0);

    BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH,
        (PUCHAR)&hashLength, sizeof(DWORD), &dataSize, 0);

    hashObject.resize(hashObjectSize);
    hash.resize(hashLength);

    if (BCryptCreateHash(hAlg, &hHash,
        hashObject.data(), hashObjectSize,
        nullptr, 0, 0) != 0)
        return "";

    BCryptHashData(hHash, (PUCHAR)data, (ULONG)size, 0);
    BCryptFinishHash(hHash, hash.data(), hashLength, 0);

    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    std::ostringstream oss;
    for (BYTE b : hash)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;

    return oss.str();
}

static void* GetTextSectionBytes(HMODULE hModule, size_t& size) {
    if (hModule == NULL) {
        return nullptr;
    }

    PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)hModule;

    PIMAGE_NT_HEADERS pNtHeaders = (PIMAGE_NT_HEADERS)((BYTE*)hModule + pDosHeader->e_lfanew);

    if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE) {
        return nullptr;
    }

    PIMAGE_SECTION_HEADER pSectionHeader = (PIMAGE_SECTION_HEADER)(pNtHeaders + 1);

    for (int i = 0; i < pNtHeaders->FileHeader.NumberOfSections; i++) {
 
        if (strncmp((char*)pSectionHeader->Name, ".text", IMAGE_SIZEOF_SHORT_NAME) == 0) {

            void* sectionStart = (void*)((BYTE*)hModule + pSectionHeader->VirtualAddress);
            size = pSectionHeader->Misc.VirtualSize;
            return sectionStart;
        }
        pSectionHeader++;
    }

    return nullptr; // no section
}

static bool VerifyDllTrust(LPCWSTR filePath) {
    WINTRUST_FILE_INFO fileInfo = { 0 };
    fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileInfo.pcwszFilePath = filePath;
    fileInfo.hFile = NULL;
    fileInfo.pgKnownSubject = NULL;

    GUID WVTPolicyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA winTrustData = { 0 };
    winTrustData.cbStruct = sizeof(WINTRUST_DATA);
    winTrustData.dwUIChoice = WTD_UI_NONE;
    winTrustData.fdwRevocationChecks = WTD_REVOCATION_CHECK_CHAIN;
    winTrustData.dwUnionChoice = WTD_CHOICE_FILE;
    winTrustData.pFile = &fileInfo;
    winTrustData.dwStateAction = WTD_STATEACTION_VERIFY;

    LONG result = WinVerifyTrust(NULL, &WVTPolicyGUID, &winTrustData);

    winTrustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &WVTPolicyGUID, &winTrustData);

    return result == ERROR_SUCCESS && result == 0;
}

void ac::DllHollowingDetector::OnScan()
{
    // module name -> hash
    static std::unordered_map<std::string, std::string>
        sLastScanResults = {};

    static HMODULE currModule = GetModuleHandleA(NULL);

	ac::ScanModules([this](const MODULEENTRY32& me32) {
        if (me32.hModule != currModule && !VerifyDllTrust(me32.szExePath)) {
            //std::wcout << L"Failed to verify trust for " << me32.szModule << L"\n";
            Detect(ac::DetectionCode::DLL_INTEGRITY_CHECK_FAIL);
        }

        size_t textSize = 0;
        void* textPtr = GetTextSectionBytes(me32.hModule, textSize);

        if (!textPtr || textSize == 0)
        {
            FlagError("Failed to get .text section of dll! (DllHollowingDetector)");
            return;
        }
       
        std::string hash = HashBufferSHA256(textPtr, textSize);
        std::wstring wideModuleName(me32.szModule);
        std::string moduleName(wideModuleName.begin(), wideModuleName.end());

        auto it = sLastScanResults.find(moduleName);
        if (it != sLastScanResults.end()) {
            if (it->second != hash) {
                this->Detect(ac::DetectionCode::LOADED_DLL_MODIFICATION);
            }
        }
        sLastScanResults[moduleName] = hash;
		});
}
