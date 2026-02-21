#pragma once

#include <iostream>
#include <atomic>
#include <vector>
#include <thread>
#include <map>
#include <functional>
#include "../utils/DetectionCodes.h"
#include <Windows.h>

// if 500 ms without heartbeat detect
#define AC_WATCHDOG_TIMEOUT_THRESHOLD 500 

namespace ac {
	namespace integrity {
		class HeartbeatMonitor {
		private:
			void WatchdogThread();
			void Detect(ac::DetectionCode code);
		private:
			std::vector<std::thread> m_watchdogThreads;
			std::map<uint64_t, uint64_t> m_lastTicks;
			std::atomic<bool> m_bStopping = false;
			std::function<void(ac::DetectionCode)> m_handler;
		public:
			HeartbeatMonitor(const std::function<void(ac::DetectionCode)>& handler, int num_threads = 2);
			~HeartbeatMonitor();

			void Heartbeat(int threadId);
		};
	}
}