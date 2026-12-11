# ABI Archaeologist — Multi-Module Ecosystem Graph Report

## 1. Analyzed Ecosystem Modules (3)

| Module | Classified Role | Arch | App Classes | Functions | Exports | Decoded IOCTLs |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: |
| **`SampleGameClient.exe`** | User-Mode PE Application / Library | x64 | 0 | 84 | 0 | 0 |
| **`SampleGameEngine_stripped.dll`** | User-Mode PE Application / Library | x64 | 15 | 139 | 4 | 0 |
| **`SampleMockDriver.sys`** | Windows Kernel Driver (WDM) | x64 | 0 | 3 | 1 | 2 |

## 2. Cross-Module Interaction Graph

```mermaid
flowchart LR
    M0["SampleGameClient.exe\n(User-Mode PE Application / Library)"]
    M1["SampleGameEngine_stripped.dll\n(User-Mode PE Application / Library)"]
    M2["SampleMockDriver.sys\n(Windows Kernel Driver (WDM))"]
    M0 -- "BootSampleEngine" -.-> M1
    M0 -- "\\.\SampleGuardDrv" --> M2
    M0 -- "IOCTL 0x80006004 (METHOD_BUFFERED)" --> M2
    M0 -- "IOCTL 0x8000200B (METHOD_NEITHER)" --> M2
```

## 3. RVA-Cited Cross-Binary Bindings (4)

- **[Dynamic GetProcAddress -> Export | Possible 78%]** `SampleGameClient.exe` -> `SampleGameEngine_stripped.dll` via **`BootSampleEngine`**
  - Evidence: SampleGameClient.exe calls GetProcAddress("BootSampleEngine") @ 0x13DE matching export in SampleGameEngine_stripped.dll @ 0x132A (module handle not statically proven)
- **[User -> Kernel Device Symlink | Confirmed 88%]** `SampleGameClient.exe` -> `SampleMockDriver.sys` via **`\\.\SampleGuardDrv`**
  - Evidence: SampleGameClient.exe references Win32 device path "\\.\SampleGuardDrv" (@ 0x6C00, xref from fn 0x13A0) exposed by kernel driver SampleMockDriver.sys
- **[User IOCTL Call -> Driver Handler | Confirmed 94%]** `SampleGameClient.exe` -> `SampleMockDriver.sys` via **`IOCTL 0x80006004 (METHOD_BUFFERED)`**
  - Evidence: SampleGameClient.exe dispatches DeviceIoControl(0x80006004) @ RVA 0x1465 [x64 arg2 via EDX/RDX dataflow] -> handled by SampleMockDriver.sys IRP_MJ_DEVICE_CONTROL @ RVA 0x6030 (cmp @ 0x6038)
- **[User IOCTL Call -> Driver Handler | Confirmed 93%]** `SampleGameClient.exe` -> `SampleMockDriver.sys` via **`IOCTL 0x8000200B (METHOD_NEITHER)`**
  - Evidence: SampleGameClient.exe dispatches NtDeviceIoControlFile(0x8000200B) @ RVA 0x14AD [x64 arg6 via [rsp+0x28] stack-slot dataflow] -> handled by SampleMockDriver.sys IRP_MJ_DEVICE_CONTROL @ RVA 0x6030 (cmp @ 0x6052)
