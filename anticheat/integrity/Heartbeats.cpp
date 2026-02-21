#include "Heartbeats.h"

void ac::integrity::HeartbeatMonitor::WatchdogThread()
{
}

void ac::integrity::HeartbeatMonitor::Detect(ac::DetectionCode code)
{
	if (m_handler)
		m_handler(code);
}

ac::integrity::HeartbeatMonitor::HeartbeatMonitor(const std::function<void(ac::DetectionCode)>& handler, int num_threads)
	: m_handler(handler)
{
	for (int i = 0; i < num_threads; i++) {
		m_watchdogThreads.emplace_back(std::thread([this]() {
			DWORD thId = GetCurrentThreadId();
			while (!m_bStopping) {
				std::this_thread::sleep_for(std::chrono::milliseconds(100));

				uint64_t now = GetTickCount64();
				for (const auto& pair : m_lastTicks) {
					if (now - pair.second > AC_WATCHDOG_TIMEOUT_THRESHOLD) {
						std::cout << "thread " << pair.first <<  " not responding\n";
						Detect(ac::DetectionCode::ANTICHEAT_THREAD_SUSPENDED);
					}
				}
				Heartbeat(thId);
			}
			}));
	}
}

ac::integrity::HeartbeatMonitor::~HeartbeatMonitor()
{
	m_bStopping = true;
	for (auto& thread : m_watchdogThreads) {
		if (thread.joinable())
			thread.join();
	}
}

void ac::integrity::HeartbeatMonitor::Heartbeat(int threadId)
{
	m_lastTicks[threadId] = GetTickCount64();
}
