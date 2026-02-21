#include "ForeignThreads.h"

static bool IsAddressWhitelisted(void* addr)
{
	if (ac::IsAddressInCurrentModule(addr))
		return true;

	static const std::array<std::string, 4> whitelist = {
		"ntdll.dll",
		"kernel32.dll",
		// winverifytrust uses a thread for some reason
		"crypt32.dll",
		"wintrust.dll"
	};

	for (int i = 0; i < whitelist.size(); i++) {
		HMODULE module = GetModuleHandleA(whitelist[i].c_str());
		if (module == NULL) continue;

		if (ac::IsAddressInModule(addr, module)) return true;
	}

	return false;
}

static bool IsSuspiciousMemory(void* addr)
{
	MEMORY_BASIC_INFORMATION mbi{};
	if (!VirtualQuery(addr, &mbi, sizeof(mbi))) return false;

	if ((mbi.Protect & PAGE_EXECUTE_READWRITE) || (mbi.Protect & PAGE_EXECUTE_WRITECOPY))
		return true;

	return false;
}


void ac::ForeignThreadDetector::OnScan()
{
	static HMODULE ntdll = ac::SafeLoadLibrary(L"ntdll.dll");
	if (!ntdll) {
		FlagError("Failed to load ntdll! (Foreign thread detector)");
		return;
	}
	
	static pNtQueryInformationThread queryThreadInfo =
		(pNtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread");

	ac::ScanThreads([this](const THREADENTRY32& te) {
		if (te.th32ThreadID == GetCurrentThreadId()) return;
		HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, te.th32ThreadID);

		PVOID startAddr = nullptr;
		// detect for foreign threads
		NTSTATUS res = queryThreadInfo(
			hThread,
			9,
			&startAddr,
			sizeof(startAddr),
			nullptr
		);

		if (!NT_SUCCESS(res)) {
			FlagError("Failed to query thread start address! (Foreign thread detector)");
			return;
		}

		if (!IsAddressWhitelisted(startAddr)) {
			std::cout << "foreign thread at " << startAddr << "\n";
			Detect(ac::DetectionCode::FOREIGN_THREAD);
		}

		// detect thread hijacking
		CONTEXT ctx = { 0 };
		ctx.ContextFlags = CONTEXT_CONTROL;
		SuspendThread(hThread);
		if (GetThreadContext(hThread, &ctx)) {
#ifdef _WIN64
			void* ip = (void*)ctx.Rip;
#else
			void* ip = (void*)ctx.Eip;
#endif
			// attacker's thread is in a whitelisted dll, it is hijacked
			// and the hijack jumps to allocated shellcode
			// destroy the attacker's plans and detect him
			if (IsSuspiciousMemory(ip)) {
				Detect(ac::DetectionCode::THREAD_HIJACKING);
			}
			if (!IsAddressWhitelisted(ip))
			{
				Detect(ac::DetectionCode::THREAD_HIJACKING);
			}
		}
		ResumeThread(hThread);
		CloseHandle(hThread);
		});
}
