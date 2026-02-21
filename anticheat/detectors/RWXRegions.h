#pragma once

#include "BaseDetector.h"
#include <iostream>

namespace ac {
	// this usually tells someone allocated an RWX page for shellcode
	// if this gets detected and we didnt do anything,
	// this is due to unusual linking, JIT
	// if we use JIT (lua, javascript) pls exclude this from the detector list
	class RWXScanner : public BaseDetector {
	public:
		using ac::BaseDetector::BaseDetector;
		void OnScan() override;
	};
}