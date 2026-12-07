// Purpose-built Windows Native NT User-Mode PE fixture (`IMAGE_SUBSYSTEM_NATIVE`).
// Contains ZERO kernel executive imports, ZERO kernel sections, and ZERO `\Device\` objects.
// Regression-tests that ABI Archaeologist does NOT misclassify every `IMAGE_SUBSYSTEM_NATIVE`
// binary (such as `smss.exe` or `autochk.exe`) as a kernel driver!

#include <cstdint>

extern "C" {

// Import a pure user-mode native `ntdll.dll` export so the PE has an authentic `ntdll.dll`-only IAT
__declspec(dllimport) unsigned long __stdcall RtlGetCurrentProcessorNumber();

int32_t NativeProcessStartup(void* /*Peb*/) {
    const unsigned long cpu = RtlGetCurrentProcessorNumber();
    return static_cast<int32_t>(cpu & 0xFFu);
}

} // extern "C"
