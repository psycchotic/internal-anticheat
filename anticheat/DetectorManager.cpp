#include "DetectorManager.h"

ac::DetectorManager::DetectorManager()
{
	auto handler = [this](ac::DetectionCode code) {
		Detect(code);
		};

	m_detectors.push_back(std::make_unique<ac::IATHookDetector>(handler));
	m_detectors.push_back(std::make_unique<ac::DebuggerDetector>(handler));
	m_detectors.push_back(std::make_unique<ac::ForeignThreadDetector>(handler));
	m_detectors.push_back(std::make_unique<ac::RWXScanner>(handler));
	m_detectors.push_back(std::make_unique<ac::DllHollowingDetector>(handler));
}

void ac::DetectorManager::PerformScan()
{
	for (const auto& pDetector : m_detectors) {
		pDetector->OnScan();
		if (pDetector->IsError()) {
			m_latestResult.errors.push_back(pDetector->GetErrorDetails());
		}
	}
}

void ac::DetectorManager::Detect(ac::DetectionCode code)
{
	this->m_latestResult.detections.push_back(code);
}
