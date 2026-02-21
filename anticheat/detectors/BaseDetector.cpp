#include "BaseDetector.h"

ac::BaseDetector::BaseDetector(const std::function<void(ac::DetectionCode)>& func)
	: m_onDetect(func)
{
}

void ac::BaseDetector::FlagError(const std::string& errorDetails)
{
	m_bError = true;
	m_errorDetails = errorDetails;
}

void ac::BaseDetector::Detect(ac::DetectionCode code)
{
	if (this->m_onDetect)
		m_onDetect(code);
}
