// Purpose-built Multi-Module Ecosystem Client executable (`SampleGameClient.exe`).
// Bridges user-mode `SampleGameEngine.dll` imports AND kernel-mode `SampleMockDriver.sys`
// (`\\.\SampleGuardDrv` symbolic link + `DeviceIoControl(0x80006004)`) for end-to-end Ecosystem Graph testing.

#include <windows.h>
#include <cstdint>

extern "C" __declspec(dllimport) void* BootSampleEngine(int32_t width, int32_t height);
extern "C" __declspec(dllimport) void  DestroySampleEntity(void* entityPtr);

int main() {
    void* world = BootSampleEngine(1920, 1080);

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
        // 0x80006004 matches `IOCTL_SAMPLE_QUERY_STATE` (`METHOD_BUFFERED`) in `SampleMockDriver.sys`!
        DeviceIoControl(hDev, 0x80006004u, nullptr, 0, &state_out, sizeof(state_out), &bytes_ret, nullptr);
        CloseHandle(hDev);
    }

    if (world) {
        DestroySampleEntity(nullptr);
    }
    return 0;
}
