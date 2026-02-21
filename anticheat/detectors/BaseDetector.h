#pragma once

#include "../utils/DetectionCodes.h"
#include <string>
#include <functional>
#include <Windows.h>

namespace ac {
	// interface for all technique detectors
	class BaseDetector {
	private:
		std::function<void(ac::DetectionCode)> m_onDetect;
		bool m_bError = false;
		std::string m_errorDetails = "";
	public:
		BaseDetector(const std::function<void(ac::DetectionCode)>& func);
		BaseDetector() = default;

		void FlagError(const std::string& errorDetails);
		void Detect(ac::DetectionCode code);

		bool IsError() const { return m_bError; }
		const std::string& GetErrorDetails() const { return m_errorDetails; }

		// this gets called in the main loop
		virtual void OnScan() = 0;
	};
}