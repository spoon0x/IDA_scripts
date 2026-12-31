# Driver emulator and data extractor

IDAPython and Unicorn script that emulates x64 drivers inside IDA pro

## Extraction

* Dispatch table: extracts all registered MajorFunctions

* Device object: dumps the important parts of the `DEVICE_OBJECT` (sddl, name, flags, sym link, type) directly from memory in case it gets overwritten during emulation

* Dynamic import resolution: supports `MmGetSystemRoutineAddress` and `FltGetRoutineAddress`. Allocates a return stub so future calls don't fail. Tracks `rax` for any `.data` writes and renames the destination global variable

* IRP and IOCTL calling: emulates handle creation and supports custom `IRP_MJ_DEVICE_CONTROL` calls. This can be used to find security checks

## Use cases

* Quickly examining a vulnerable driver's major functions and access controls. Can also be used to test IOCTLs without loading the driver on a system

* Deobfuscating dynamic imports using (`MmGetSystemRoutineAddress`, `FltGetRoutineAddress`) and renaming their `.data` pointers

* Examining a driver's call chain during entry


## Call hooks

**Dynamic imports**

`MmGetSystemRoutineAddress` and `FltGetRoutineAddress`

Reads the import string, allocates a return stub and renames global variables in IDA if `RENAME_DYNAMIC_IMPORTS` is enabled

**Device creation**

`IoCreateDevice`, `IoCreateDeviceSecure`, `WdmlibIoCreateDeviceSecure`, `IoCreateSymbolicLink`

Creates a fake `DEVICE_OBJECT` and saves the important data inside a dictionary. Dumped in `dumpDevObj`

**IO completion**

`IofCompleteRequest`

Reads `Irp->IoStatus.Status` and `Irp->IoStatus.Information`, returns without overwriting `rax`

**Checks**

`SeSinglePrivilegeCheck`

Hooks privilege checks to always return true

**Memory**

`ExAllocatePool`, `ExAllocatePoolWithTag`, `ExAllocatePool2`, `memcpy`, `memmove`, `RtlCopyMemory`

Allocates pages inside emulator, copies data, silently passes on error

**Strings**

`RtlInitUnicodeString`, `RtlInitAnsiString`, `RtlCompareUnicodeString`

Inits strings, performs case sensitive and insensitive comparisons

**Fallback**

All unrecognized/unsupported functions return `rax = 0`



## Usage

1. Install unicorn inside IDAPython `pip install unicorn`

2. Load the driver and run the script with `File -> Script file...`

3. Optionally set up your own `sendIRP` and `sendDeviceIoControl` calls or change settings at the top of the file



## Output example

```
[*] Starting emu at: 0x14000b000
[*] ExAllocatePoolWithTag called
    - Allocated 0x100 bytes at 0xa0000000
[*] RtlInitUnicodeString called
    - RtlInitUnicodeString(0x700ffe40, "\Device\IOMap") srcAddress = 0x700ffe60
[*] RtlInitUnicodeString called
    - RtlInitUnicodeString(0x700ffd58, "IoCreateDeviceSecure") srcAddress = 0x1400052a0
[*] MmGetSystemRoutineAddress called
    - MmGetSystemRoutineAddress("IoCreateDeviceSecure")
Renamed MmGetSystemRoutineAddress_ret_ptr to IoCreateDeviceSecure
IoCreateDeviceSecure written to MmGetSystemRoutineAddress_ret_ptr(qword_140007288)
[*] RtlInitUnicodeString called
    - RtlInitUnicodeString(0x700ffd58, "IoValidateDeviceIoControlAccess") srcAddress = 0x1400052d0
[*] MmGetSystemRoutineAddress called
    - MmGetSystemRoutineAddress("IoValidateDeviceIoControlAccess")
Renamed IoValidateDeviceIoControlAccess to IoValidateDeviceIoControlAccess
IoValidateDeviceIoControlAccess written to IoValidateDeviceIoControlAccess(qword_140007280)
[*] IoCreateDeviceSecure called
    - DefaultSDDLString (0x700ffe30): D:P(A;;GA;;;SY)(A;;GA;;;BA)
    - Fake DEVICE_OBJECT created 0xa0001000 ("\Device\IOMap", extSize = 0x98)
[*] RtlInitUnicodeString called
    - RtlInitUnicodeString(0x700ffe50, "\DosDevices\IOMap") srcAddress = 0x700ffe80
[*] IoCreateSymbolicLink called
[+] IoCreateSymbolicLink
    SymbolicLinkName (RCX): \DosDevices\IOMap
    DeviceName       (RDX): \Device\IOMap
[*] KeInitializeMutex called

==================================================
[+] DRIVER_OBJECT Dump:
    DriverUnload                           : 0x140002990 (drvUnload)
    IRP_MJ_CREATE                    (0x00): 0x1400025e0 (IOCTL_F)
    IRP_MJ_CLOSE                     (0x02): 0x1400025e0 (IOCTL_F)
    IRP_MJ_READ                      (0x03): 0x1400025e0 (IOCTL_F)
    IRP_MJ_WRITE                     (0x04): 0x1400025e0 (IOCTL_F)
    IRP_MJ_DEVICE_CONTROL            (0x0E): 0x1400025e0 (IOCTL_F)
    IRP_MJ_POWER                     (0x16): 0x140002930 (sub_140002930)
==================================================


==================================================
[+] DEVICE_OBJECT Dump:
  [Device {idx}]        : 0xa0001000 (NextDevice: 0x0)
    DeviceName          : \Device\IOMap
    SymbolicLinks       : \DosDevices\IOMap
    DeviceType          : 0x22 (FILE_DEVICE_UNKNOWN)
    Characteristics     : 0x0
    Flags               : 0x2004
    StackSize           : 0x1
    DeviceExtension     : 0xa0001200 (AllocSize: 0x98)
    SDDL                : D:P(A;;GA;;;SY)(A;;GA;;;BA)
    ExtData[0..3]       : 0x0000000000000000 0x0000000000000000 0x0000000000000000 0x0000000000000000
==================================================



[+] Calling IRP_MJ_CREATE
[*] IofCompleteRequest called
    - IofCompleteRequest(IRP* = 0xa0002000, Status = 0x0, Info = 0x0)
[+] MJ_F = 0x0, IOCTL = 0x0
    [*] Status = 0x0, Info = 0, Bytes = 


[+] Calling DeviceIoControl
[*] DeviceIoControl IOCTL = 0x830020d8 Handler = 0x1400025e0
[*] IofCompleteRequest called
    - IofCompleteRequest(IRP* = 0xa0003000, Status = 0x0, Info = 0x4)
[+] NTSTATUS = 0x0, OutSize = 4
    OutBuffer (4 bytes): 00 00 00 01
```
