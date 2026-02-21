#pragma once

namespace ac {
	// codes for different types of techniques
	enum class DetectionCode {
		// foreign thread was created in our process
		FOREIGN_THREAD,
		// one of the threads' instruction pointer has changed
		THREAD_HIJACKING,
		// IAT injection attempts
		IMPORT_TABLE_MODIFICATION,
		// memory region with RWX protection found
		// commonly used for injection
		RWX_REGION_FOUND,
		// DLL checksum mismatch
		DLL_INTEGRITY_CHECK_FAIL,
		// DLL hollowing, .text changes
		LOADED_DLL_MODIFICATION,
		// peb->BeingDebugged == 0x01
		BEING_DEBUGGED,
		// one of our threads is suspended
		ANTICHEAT_THREAD_SUSPENDED,
	};
}