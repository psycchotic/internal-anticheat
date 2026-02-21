#pragma once

#include "detectors/ForeignThreads.h"
#include "detectors/DebuggerPresent.h"
#include "detectors/RWXRegions.h"
#include "detectors/ImportTableHooks.h"
#include "detectors/DllHollowing.h"
#include <initializer_list>

#include <vector>
#include <memory>

namespace ac {
	struct DetectorScanResult {
		std::vector<ac::DetectionCode> detections;
		std::vector<std::string> errors;
	};

	class DetectorManager {
	private:
		std::vector<std::unique_ptr<ac::BaseDetector>> m_detectors;
		DetectorScanResult m_latestResult;
	public:
		DetectorManager();

		const DetectorScanResult& GetScanResults() const { return m_latestResult; }
		void PerformScan();
		void Detect(ac::DetectionCode code);
	};
}