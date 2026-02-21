#pragma once

#include "BaseDetector.h"
#include "../utils/ModuleUtils.h"
#include <iostream>

namespace ac {
	// https://www.ired.team/offensive-security/code-injection-process-injection/import-adress-table-iat-hooking
	class IATHookDetector : public BaseDetector {
	public:
		using BaseDetector::BaseDetector;

		void OnScan() override;
	};
}