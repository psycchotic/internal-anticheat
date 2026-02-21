#pragma once

#include "ModuleUtils.h"
#include <winternl.h>
#include <string>

namespace ac {
	HMODULE SafeLoadLibrary(LPCWSTR str);
}