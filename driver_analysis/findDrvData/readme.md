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

