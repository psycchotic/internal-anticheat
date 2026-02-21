#pragma once

#include <Windows.h>
#include <psapi.h>
#include <TlHelp32.h>
#include <functional>

#pragma comment(lib, "psapi.lib")

namespace ac {
	bool IsAddressInModule(void* ptr, HMODULE module);
	bool IsAddressInCurrentModule(void* ptr);
	void ScanThreads(const std::function<void(const THREADENTRY32&)>& callback);
	void ScanModules(const std::function<void(const MODULEENTRY32&)>& callback);
}