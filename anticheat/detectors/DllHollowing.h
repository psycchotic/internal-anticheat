#pragma once

#include <sstream>
#include <iomanip>
#include <iostream>

#include "BaseDetector.h"
#include "../utils/ModuleUtils.h"
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <iostream>
#include <string>

#pragma comment(lib, "wintrust.lib")
namespace ac {
	// Checks for DLL hollowing,
	// bad DLLs (WinVerifyTrust)
	class DllHollowingDetector : public BaseDetector {
	public:
		using BaseDetector::BaseDetector;

		void OnScan() override;
	};
}