# internal-anticheat
A simple C++ anticheat mainly against DLL injection and other code execution exploits. You can find a usage example in `anticheat.cpp`
- This AC protects against foreign threads, import table hooking, DLL hollowing and debuggers.
- All allocated RWX memory regions are detected, if you are using JIT in your code, please exclude the RWX scanner from the detector list in `DetectorManager.cpp`
- Protection against third party thread freezes via heartbeat monitoring

# Vulnerabilities
List of stuff that this anticheat does not detect:
- Almost any kernel, hypervisor or HAL injection method (as long as they bypass integrity checks)
- External memory writes / reads (you would have to protect it yourself or go kernel to strip off a handle's rights)
- Some manual map methods that dont allocate RWX regions or use other advanced trickery

# TODO for you
- If you will use a module that utilizes threads, whitelist it in `ForeignThreads.cpp`
- Go kernel mode (if you want this to be serious) and add more advanced protection
- Handle detections by crashing the process and logging the detection
- Encrypt strings for harder reverse engineering, you can use xorstr
