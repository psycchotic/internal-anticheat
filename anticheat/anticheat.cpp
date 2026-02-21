// anticheat.cpp : Этот файл содержит функцию "main". Здесь начинается и заканчивается выполнение программы.
//

#include "DetectorManager.h"
#include "integrity/Heartbeats.h"
#include <chrono>
#include <thread>
#include <processthreadsapi.h>

int main()
{
	ac::DetectorManager mgr;
	ac::integrity::HeartbeatMonitor heartbeatMon([&mgr](ac::DetectionCode code) {
		mgr.Detect(code);
		});

	int threadId = GetCurrentThreadId();
	std::cout << "thread id: " << threadId << "\n";
	std::cout << "process id: " << GetCurrentProcessId() << "\n";
	int c = 0;
	while (true) {
		mgr.PerformScan();
		const auto& res = mgr.GetScanResults();
		if (res.errors.size() == 0 && res.detections.size() == 0) {
			std::this_thread::sleep_for(std::chrono::milliseconds(50));
			continue;
		}

		for (const auto& dtc : res.detections) {
			std::cout << "detection, code: " << static_cast<int>(dtc) << "\n";
		}
		for (const auto& err : res.errors) {
			std::cout << "error, desc: " << err << "\n";
		}

		heartbeatMon.Heartbeat(threadId);
		std::this_thread::sleep_for(std::chrono::milliseconds(50));

		// suspend thread after 5 scans to simulate attacker freezing main thread
		// heartbeat monitor must log this
		c++;

		if (c == 5) {
			SuspendThread(GetCurrentThread());
		}
	}
	return 0;
}
