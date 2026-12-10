# ABI Archaeologist — Multi-Module Ecosystem Graph Report

## 1. Analyzed Ecosystem Modules (3)

| Module | Classified Role | Arch | App Classes | Functions | Exports | Decoded IOCTLs |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: |
| **`SampleGameClient.exe`** | User-Mode PE Application / Library | x64 | 0 | 84 | 0 | 0 |
| **`SampleGameEngine.dll`** | User-Mode PE Application / Library | x64 | 15 | 139 | 4 | 0 |
| **`SampleMockDriver.sys`** | Windows Kernel Driver (WDM) | x64 | 0 | 3 | 1 | 2 |

## 2. Cross-Module Interaction Graph

```mermaid
flowchart LR
    M0["SampleGameClient.exe\n(User-Mode PE Application / Library)"]
    M1["SampleGameEngine.dll\n(User-Mode PE Application / Library)"]
    M2["SampleMockDriver.sys\n(Windows Kernel Driver (WDM))"]
    M0 -- "BootSampleEngine" --> M1
    M0 -- "DestroySampleEntity" --> M1
    M0 -- "\\.\SampleGuardDrv" --> M2
    M0 -- "IOCTL 0x80006004 (METHOD_BUFFERED)" --> M2
```

## 3. RVA-Cited Cross-Binary Bindings (4)

- **[PE Import -> Export]** `SampleGameClient.exe` -> `SampleGameEngine.dll` via **`BootSampleEngine`**
  - Evidence: SampleGameClient.exe (0x13B9) imports SampleGameEngine.dll!BootSampleEngine @ export RVA 0x132A
- **[PE Import -> Export]** `SampleGameClient.exe` -> `SampleGameEngine.dll` via **`DestroySampleEntity`**
  - Evidence: SampleGameClient.exe (0x144B) imports SampleGameEngine.dll!DestroySampleEntity @ export RVA 0x10FA
- **[User -> Kernel Device Symlink]** `SampleGameClient.exe` -> `SampleMockDriver.sys` via **`\\.\SampleGuardDrv`**
  - Evidence: SampleGameClient.exe references Win32 device path "\\.\SampleGuardDrv" (@ 0x6BB0) exposed by kernel driver SampleMockDriver.sys
- **[User DeviceIoControl -> Driver IOCTL]** `SampleGameClient.exe` -> `SampleMockDriver.sys` via **`IOCTL 0x80006004 (METHOD_BUFFERED)`**
  - Evidence: SampleGameClient.exe dispatches DeviceIoControl(0x80006004) @ RVA 0x1435 -> handled by SampleMockDriver.sys IRP_MJ_DEVICE_CONTROL @ RVA 0x6030 (cmp @ 0x6038)
