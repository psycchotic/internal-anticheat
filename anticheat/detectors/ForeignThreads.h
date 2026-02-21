#pragma once

#include "BaseDetector.h"
#include <TlHelp32.h>
#include <winternl.h>
#include <iostream>
#include <array>
#include "../utils/ModuleUtils.h"
#include "../utils/SafeFunctions.h"

namespace ac {
	/*
__kernel_entry NTSTATUS NtQueryInformationThread(
[in]            HANDLE          ThreadHandle,
[in]            THREADINFOCLASS ThreadInformationClass,
[in, out]       PVOID           ThreadInformation,
[in]            ULONG           ThreadInformationLength,
[out, optional] PULONG          ReturnLength
);
*/
	typedef NTSTATUS(NTAPI* pNtQueryInformationThread)(
		HANDLE,
		LONG,
		PVOID,
		ULONG,
		PULONG
		);

	// checks for foreign threads + thread hijacking
	class ForeignThreadDetector : public BaseDetector {
	public:
		using BaseDetector::BaseDetector;

		void OnScan() override;
	};
}