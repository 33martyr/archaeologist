// Purpose-built Multi-Module Ecosystem Client executable (`SampleGameClient.exe`).
// Bridges user-mode `SampleGameEngine.dll` (static import + dynamic `GetProcAddress`) AND
// kernel-mode `SampleMockDriver.sys`:
//  - `\\.\SampleGuardDrv` symbolic link
//  - `DeviceIoControl(0x80006004)` (x64 EDX/RDX arg2 -> `METHOD_BUFFERED`)
//  - `NtDeviceIoControlFile(0x8000200B)` (x64 [rsp+0x28] arg6 -> `METHOD_NEITHER`)

#include <windows.h>
#include <cstdint>

extern "C" __declspec(dllimport) void* BootSampleEngine(int32_t width, int32_t height);
extern "C" __declspec(dllimport) void  DestroySampleEntity(void* entityPtr);

extern "C" __declspec(dllimport) long __stdcall NtDeviceIoControlFile(
    HANDLE FileHandle,
    HANDLE Event,
    void* ApcRoutine,
    void* ApcContext,
    void* IoStatusBlock,
    ULONG IoControlCode,
    void* InputBuffer,
    ULONG InputBufferLength,
    void* OutputBuffer,
    ULONG OutputBufferLength);

int main() {
    void* world = BootSampleEngine(1920, 1080);

    HMODULE hEng = GetModuleHandleW(L"SampleGameEngine.dll");
    if (hEng) {
        volatile FARPROC dyn_boot = GetProcAddress(hEng, "BootSampleEngine");
        (void)dyn_boot;
    }

    HANDLE hDev = CreateFileW(
        L"\\\\.\\SampleGuardDrv",
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (hDev != INVALID_HANDLE_VALUE) {
        uint64_t state_out = 0;
        DWORD bytes_ret = 0;
        // 0x80006004 matches `IOCTL_SAMPLE_QUERY_STATE` (`METHOD_BUFFERED`) via x64 EDX/RDX arg2
        DeviceIoControl(hDev, 0x80006004u, nullptr, 0, &state_out, sizeof(state_out), &bytes_ret, nullptr);

        // 0x8000200B matches `IOCTL_SAMPLE_RAW_USERPTR` (`METHOD_NEITHER`) via x64 [rsp+0x28] arg6
        uint64_t iosb[2] = {0, 0};
        NtDeviceIoControlFile(
            hDev, nullptr, nullptr, nullptr, iosb,
            0x8000200Bu,
            nullptr, 0, &state_out, sizeof(state_out));
        CloseHandle(hDev);
    }

    if (world) {
        DestroySampleEntity(nullptr);
    }
    return 0;
}
