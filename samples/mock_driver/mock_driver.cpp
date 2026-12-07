// Purpose-built synthetic Windows x64 WDM Driver-Surface PE fixture (zero WDK required).
// Exercises `IMAGE_SUBSYSTEM_NATIVE`, `INIT`/`PAGE` kernel sections, `GsDriverEntry` -> `DriverEntry` unwrap,
// WDM `DRIVER_OBJECT->MajorFunction` dispatch table registration, UTF-16LE `\Device\` & `\DosDevices\` leads,
// and `CTL_CODE` IOCTL decoding (`METHOD_BUFFERED` vs high-risk `METHOD_NEITHER`).

#include <cstdint>
#include <intrin.h>

#pragma section("INIT", read, execute)
#pragma section("PAGE", read, execute)

namespace {

// Exact x64 Windows WDM ABI layout for `DRIVER_OBJECT` (`DriverUnload` @ +0x68, `MajorFunction[0..27]` @ +0x70)
using PDRIVER_DISPATCH = int32_t (*)(void* DeviceObject, void* Irp);
using PDRIVER_UNLOAD   = void (*)(void* DriverObject);

struct MOCK_DRIVER_OBJECT_X64 {
    uint8_t          reserved_header[0x68];
    PDRIVER_UNLOAD   DriverUnload;          // +0x68
    PDRIVER_DISPATCH MajorFunction[28];     // +0x70 (+0xE0 = IRP_MJ_DEVICE_CONTROL [14])
};

struct MOCK_IO_STACK_LOCATION {
    uint8_t  MajorFunction;
    uint8_t  MinorFunction;
    uint8_t  Flags;
    uint8_t  Control;
    uint32_t Padding;
    uint32_t OutputBufferLength;
    uint32_t InputBufferLength;
    uint32_t IoControlCode;
};

constexpr uint32_t make_ctl_code(uint32_t dev_type, uint32_t func, uint32_t method, uint32_t access) {
    return (dev_type << 16) | (access << 14) | (func << 2) | method;
}

// 0x80006004: Custom Device 0x8000, Function 0x801, METHOD_BUFFERED (0), FILE_READ_ACCESS (1)
constexpr uint32_t IOCTL_SAMPLE_QUERY_STATE = make_ctl_code(0x8000u, 0x801u, 0u, 1u);
// 0x8000200B: Custom Device 0x8000, Function 0x802, METHOD_NEITHER (3), FILE_ANY_ACCESS (0)
constexpr uint32_t IOCTL_SAMPLE_RAW_USERPTR = make_ctl_code(0x8000u, 0x802u, 3u, 0u);

static volatile const wchar_t* g_ActiveDeviceName = nullptr;
static volatile const wchar_t* g_ActiveSymLink    = nullptr;
static volatile uint64_t g_LastTimestamp          = 0;

} // namespace

extern "C" {

__declspec(code_seg("PAGE"))
int32_t MockIrpCreateClose(void* /*DeviceObject*/, void* /*Irp*/) {
    return 0; // STATUS_SUCCESS
}

__declspec(code_seg("PAGE"))
__declspec(noinline)
int32_t MockIrpDeviceControl(void* /*DeviceObject*/, void* IrpStackPtr) {
    auto* stack = static_cast<MOCK_IO_STACK_LOCATION*>(IrpStackPtr);
    const uint32_t code = stack ? stack->IoControlCode : 0u;

    if (code == IOCTL_SAMPLE_QUERY_STATE) {
        g_LastTimestamp = __rdtsc();
        return 0;
    }
    if (code == IOCTL_SAMPLE_RAW_USERPTR) {
        g_LastTimestamp = __rdtsc() ^ 0xCBF29CE484222325ull;
        return 0;
    }
    return static_cast<int32_t>(0xC0000010u); // STATUS_INVALID_DEVICE_REQUEST
}

__declspec(code_seg("PAGE"))
void MockDriverUnload(void* /*DriverObject*/) {
    g_ActiveDeviceName = nullptr;
    g_ActiveSymLink = nullptr;
}

__declspec(code_seg("INIT"))
__declspec(dllexport)
__declspec(noinline)
int32_t DriverEntry(MOCK_DRIVER_OBJECT_X64* DriverObject, void* /*RegistryPath*/) {
    g_ActiveDeviceName = L"\\Device\\SampleGuardDrv";
    g_ActiveSymLink    = L"\\DosDevices\\SampleGuardDrv";

    if (!DriverObject) return static_cast<int32_t>(0xC000000Du);

    DriverObject->DriverUnload      = &MockDriverUnload;
    DriverObject->MajorFunction[0]  = &MockIrpCreateClose;    // IRP_MJ_CREATE
    DriverObject->MajorFunction[2]  = &MockIrpCreateClose;    // IRP_MJ_CLOSE
    DriverObject->MajorFunction[14] = &MockIrpDeviceControl;  // IRP_MJ_DEVICE_CONTROL (+0xE0)
    return 0;
}

static uint64_t g_MockGsCookie = 0x2B992DDFA232ull;

__declspec(noinline)
void MockSecurityInitCookie() {
    g_MockGsCookie ^= __rdtsc();
}

// Authentic `/GS` GsDriverEntry wrapper (`call __security_init_cookie; jmp DriverEntry`)
__declspec(code_seg("INIT"))
int32_t GsDriverEntry(MOCK_DRIVER_OBJECT_X64* DriverObject, void* RegistryPath) {
    MockSecurityInitCookie();
    return DriverEntry(DriverObject, RegistryPath);
}

} // extern "C"
