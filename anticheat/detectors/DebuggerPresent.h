#pragma once

#include "BaseDetector.h"
#include <Windows.h>
#include <winternl.h>

namespace ac {
	PEB* GetCurrentPEB();

	// checks for debugger presence
	class DebuggerDetector : public BaseDetector {
	public:
		using BaseDetector::BaseDetector;
		
		void OnScan() override;
	};
}