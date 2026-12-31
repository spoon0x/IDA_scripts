#tested with IOMap64, BEDaisy, _________

import idaapi
import idautils
import idc
import ida_ua
import ida_idp
from unicorn import *
from unicorn.x86_const import *
import struct
import ctypes


#settings
RENAME_DYNAMIC_IMPORTS = True #renames destination of MmGetSystemRoutineAddress 
MAX_EMU_STEPS = 200000

#memory layout
STACK_ADDRESS = 0x70000000
STACK_SIZE = 0x100000
FAKE_DRIVER_OBJ = 0x80000000
FAKE_REG_PATH = 0x80001000
API_HOOK_BASE = 0x90000000
HEAP_BASE = 0xA0000000
GS_BASE = 0xB0000000


next_heap_addy = HEAP_BASE
next_dyn_hook = API_HOOK_BASE + 0x8000
skip_next_rip = None
created_devices = {}


IRP_MJ_NAMES = [
    "IRP_MJ_CREATE",                    
    "IRP_MJ_CREATE_NAMED_PIPE",         
    "IRP_MJ_CLOSE",                     
    "IRP_MJ_READ",                      
    "IRP_MJ_WRITE",                     
    "IRP_MJ_QUERY_INFORMATION",         
    "IRP_MJ_SET_INFORMATION",           
    "IRP_MJ_QUERY_EA",                  
    "IRP_MJ_SET_EA",                    
    "IRP_MJ_FLUSH_BUFFERS",             
    "IRP_MJ_QUERY_VOLUME_INFORMATION",  
    "IRP_MJ_SET_VOLUME_INFORMATION",    
    "IRP_MJ_DIRECTORY_CONTROL",         
    "IRP_MJ_FILE_SYSTEM_CONTROL",       
    "IRP_MJ_DEVICE_CONTROL",            
    "IRP_MJ_INTERNAL_DEVICE_CONTROL",   
    "IRP_MJ_SHUTDOWN",                  
    "IRP_MJ_LOCK_CONTROL",              
    "IRP_MJ_CLEANUP",                   
    "IRP_MJ_CREATE_MAILSLOT",           
    "IRP_MJ_QUERY_SECURITY",            
    "IRP_MJ_SET_SECURITY",              
    "IRP_MJ_POWER",                     
    "IRP_MJ_SYSTEM_CONTROL",            
    "IRP_MJ_DEVICE_CHANGE",             
    "IRP_MJ_QUERY_QUOTA",               
    "IRP_MJ_SET_QUOTA",                 
    "IRP_MJ_PNP",                       
]

FILE_DEVICE_TYPES = {
    0x00000001: "FILE_DEVICE_BEEP",
    0x00000002: "FILE_DEVICE_CD_ROM",
    0x00000007: "FILE_DEVICE_DISK",
    0x00000008: "FILE_DEVICE_DISK_FILE_SYSTEM",
    0x0000000B: "FILE_DEVICE_KEYBOARD",
    0x0000000F: "FILE_DEVICE_MOUSE",
    0x00000012: "FILE_DEVICE_NETWORK",
    0x00000022: "FILE_DEVICE_UNKNOWN",
    0x0000002A: "FILE_DEVICE_BUS_EXTENDER",
    0x0000002D: "FILE_DEVICE_MASS_STORAGE",
}



#helpers

def readUniStr(uc, addy):
    try:
        header = uc.mem_read(addy, 16)
        length, maxLen, padding, bufferPtr = struct.unpack("<HHIQ", header)
        if bufferPtr == 0 or length == 0:
            return "<Empty>"
        raw_str = uc.mem_read(bufferPtr, length)
        return raw_str.decode("utf-16le", errors = "ignore")
    except Exception as e:
        return f"<Unreadable str at {hex(addy)}. Err: {e}>"


def readCStr(uc, addy, maxLen = 512):
    if addy == 0:
        return ""
    rawStr = bytearray()
    for i in range(0, maxLen, 1):
        try:
            wchar = uc.mem_read(addy + i, 1)
            if wchar == b"\x00":
                break
            rawStr.extend(wchar)
        except UcError:
            break
    return rawStr.decode("utf-8", errors = "ignore")


def readWStr(uc, addy, maxLen = 512):
    if addy == 0:
        return ""
    rawStr = bytearray()
    for i in range(0, maxLen, 2):
        try:
            wchar = uc.mem_read(addy + i, 2)
            if wchar == b"\x00\x00":
                break
            rawStr.extend(wchar)
        except UcError:
            break
    return rawStr.decode("utf-16le", errors="ignore")







#driver interaction

def sendIRP(uc, drvObjAddy, devObjAddy, mjFunc, ioctlCode = 0, bytesIn = b"", outSize = 0x100):
    """
        emulates sending an irp request by creating a fake irp and calling the MajorFunction handler (tested with IRP_MJ_CREATE)
    """

    global next_heap_addy, skip_next_rip

    ioctlF_ptr = struct.unpack("<Q", uc.mem_read(drvObjAddy + 0x70 + (mjFunc * 8), 8))[0] #find function pointer for this mjFunc
    if ioctlF_ptr == 0:
        print(f"[-] No handler for MajorFunction {hex(mjFunc)}")
        return None, b""

    fakeIRP = next_heap_addy
    fakeIOSL = next_heap_addy + 0x200
    fakeSysBuff = next_heap_addy + 0x400
    next_heap_addy += 0x1000

    uc.mem_write(fakeIRP, b"\x00" * 0x200)
    uc.mem_write(fakeIOSL, b"\x00" * 0x200)
    uc.mem_write(fakeSysBuff, b"\x00" * 0x400)

    if bytesIn:
        uc.mem_write(fakeSysBuff, bytesIn)

    #setting up IO_STACK_LOCATION
    uc.mem_write(fakeIOSL + 0x00, struct.pack("<B", mjFunc))     
    uc.mem_write(fakeIOSL + 0x08, struct.pack("<I", outSize))        
    uc.mem_write(fakeIOSL + 0x10, struct.pack("<I", len(bytesIn))) #InputBufferLength
    uc.mem_write(fakeIOSL + 0x18, struct.pack("<I", ioctlCode))  #IoControlCode
    uc.mem_write(fakeIOSL + 0x28, struct.pack("<Q", devObjAddy)) #DeviceObject

    #set up IRP
    uc.mem_write(fakeIRP + 0x18, struct.pack("<Q", fakeSysBuff)) #AssociatedIrp.SystemBuffer
    uc.mem_write(fakeIRP + 0xB8, struct.pack("<Q", fakeIOSL))  #CurrentStackLocation

    rsp = STACK_ADDRESS + STACK_SIZE - 0x100
    uc.mem_write(rsp, struct.pack("<Q", API_HOOK_BASE)) #stack
    uc.reg_write(UC_X86_REG_RSP, rsp)
    uc.reg_write(UC_X86_REG_RCX, devObjAddy)
    uc.reg_write(UC_X86_REG_RDX, fakeIRP)

    currRIP = ioctlF_ptr
    stepsLeft = 100000

    while stepsLeft > 0:
        skip_next_rip = None
        try:
            uc.emu_start(currRIP, API_HOOK_BASE, count= stepsLeft)
            status = uc.reg_read(UC_X86_REG_EAX) #rax from IofCompleteRequest
            info = struct.unpack("<Q", uc.mem_read(fakeIRP + 0x38, 8))[0] #IO_STATUS_BLOCK + 8
            outBytes = bytes(uc.mem_read(fakeSysBuff, min(info, 0x100))) if info > 0 else b""
            print(f"[+] MJ_F = {hex(mjFunc)}, IOCTL = {hex(ioctlCode)}\n    [*] Status = {hex(status)}, Info = {info}, Bytes = {outBytes.hex()}")
            return status, outBytes
        except UcError as e:
            if skip_next_rip is not None:
                currRIP = skip_next_rip
                stepsLeft -= 10
                continue
            print(f"[-] Emu stopped: {e} at RIP = {hex(uc.reg_read(UC_X86_REG_RIP))}")
            break
    return None, b""


def sendDeviceIoControl(uc, drvObjAddy, devObjAddy, iocltCode, bytesIn = b"", outBytesLen = 0x100):
    """
        emulates DeviceIoControl, similar to sendIRP with extra setup for ioctl input (IRP_MJ_DEVICE_CONTROL)
    """

    global next_heap_addy, skip_next_rip

    #driverObj->MajorFunction[0x0E] = (driver_obj_addr + 0x70 + 0x0E * 8 = 0xE0)
    ioctlF_ptr = struct.unpack("<Q", uc.mem_read(drvObjAddy + 0x70 + (0x0E * 8), 8))[0] #find ioctl handler
    if ioctlF_ptr == 0:
        print(f"[-] No handler for IRP_MJ_DEVICE_CONTROL")
        return None, 0, b""

    #normalize input into bytes
    if isinstance(bytesIn, (ctypes.Structure, bytes, bytearray)):
        argBytes = bytes(bytesIn)
    elif bytesIn is None:
        argBytes = b""
    else:
        raise TypeError("[-] bytesIn must be bytes, bytearray, or ctypes.Structure")

    argBytesLen = len(argBytes)
    realSize = max(argBytesLen, outBytesLen, 0x100)
    alignedSize = (realSize + 0xFFF) & ~0xFFF #align pages

    #creating fake IRP, IO_STACK_LOCATION, MDL, SystemBuffer and UserBuffer
    fakeIRP = next_heap_addy
    fakeIOSL = next_heap_addy + 0x200
    fakeMDL = next_heap_addy + 0x400
    fakeSysBuff = next_heap_addy + 0x1000
    fakeUsrBuff = fakeSysBuff + alignedSize
    next_heap_addy += 0x1000 + (alignedSize * 2)

    uc.mem_write(fakeIRP, b"\x00" * 0x200)
    uc.mem_write(fakeIOSL, b"\x00" * 0x200)
    uc.mem_write(fakeMDL, b"\x00" * 0x200)
    uc.mem_write(fakeSysBuff, b"\x00" * alignedSize)
    uc.mem_write(fakeUsrBuff, b"\x00" * alignedSize)

    if argBytes:
        uc.mem_write(fakeSysBuff, argBytes)
        uc.mem_write(fakeUsrBuff, argBytes)

    #transfer method (bits 1 and 2)
    method = iocltCode & 0x3

    uc.mem_write(fakeIOSL + 0, struct.pack("<B", 0x0E))    #MajorFunction = IRP_MJ_DEVICE_CONTROL
    uc.mem_write(fakeIOSL + 8, struct.pack("<I", outBytesLen)) #Parameters.DeviceIoControl.OutputBufferLength
    uc.mem_write(fakeIOSL + 0x10, struct.pack("<I", argBytesLen))      #Parameters.DeviceIoControl.InputBufferLength
    uc.mem_write(fakeIOSL + 0x18, struct.pack("<I", iocltCode))   #Parameters.DeviceIoControl.IoControlCode
    uc.mem_write(fakeIOSL + 0x20, struct.pack("<Q", fakeUsrBuff))    #Parameters.DeviceIoControl.Type3InputBuffer
    uc.mem_write(fakeIOSL + 0x28, struct.pack("<Q", devObjAddy))    #DeviceObject


    uc.mem_write(fakeIRP + 0x18, struct.pack("<Q", fakeSysBuff))   #AssociatedIrp.SystemBuffer (METHOD_BUFFERED)
    uc.mem_write(fakeIRP + 0x48, struct.pack("<Q", fakeIRP + 0x30))             #UserIosb
    uc.mem_write(fakeIRP + 0x70, struct.pack("<Q", fakeUsrBuff))  #UserBuffer (METHOD_NEITHER)
    uc.mem_write(fakeIRP + 0xB8, struct.pack("<Q", fakeIOSL))  #Tail.Overlay.CurrentStackLocation

    #set uo mdl if METHOD_IN_DIRECT or METHOD_OUT_DIRECT
    if method in (1, 2):
        uc.mem_write(fakeMDL + 0x0A, struct.pack("<H", 0x0001))   #MdlFlags
        uc.mem_write(fakeMDL + 0x18, struct.pack("<Q", fakeUsrBuff)) #MappedSystemVa
        uc.mem_write(fakeMDL + 0x20, struct.pack("<Q", fakeUsrBuff & ~0xFFF)) #StartVa
        uc.mem_write(fakeMDL + 0x28, struct.pack("<I", outBytesLen))   #ByteCount
        uc.mem_write(fakeIRP + 0x08, struct.pack("<Q", fakeMDL))     #MdlAddress

    #stack reset
    rsp = STACK_ADDRESS + STACK_SIZE - 0x100
    uc.mem_write(rsp, struct.pack("<Q", API_HOOK_BASE))
    uc.reg_write(UC_X86_REG_RSP, rsp)

    #args
    uc.reg_write(UC_X86_REG_RCX, devObjAddy)
    uc.reg_write(UC_X86_REG_RDX, fakeIRP)

    print(f"[*] DeviceIoControl IOCTL = {hex(iocltCode)} Handler = {hex(ioctlF_ptr)}")

    currRIP = ioctlF_ptr
    stepsLeft = 100000

    while stepsLeft > 0:
        skip_next_rip = None
        try:
            uc.emu_start(currRIP, API_HOOK_BASE, count=stepsLeft)
            status = uc.reg_read(UC_X86_REG_EAX)
            info = struct.unpack("<Q", uc.mem_read(fakeIRP + 0x38, 8))[0] #IO_STATUS_BLOCK.Information

            # Read output from the appropriate buffer based on IOCTL transfer method
            out_src = fakeUsrBuff if method in (1, 2, 3) else fakeSysBuff
            read_len = min(info if info > 0 else outBytesLen, outBytesLen)
            out_data = bytes(uc.mem_read(out_src, read_len)) if read_len > 0 else b""

            print(f"[+] NTSTATUS = {hex(status)}, OutSize = {info}")
            if out_data:
                print(f"    OutBuffer ({len(out_data)} bytes): {out_data.hex(' ')}")
            return status, info, out_data

        except UcError as e:
            if skip_next_rip is not None:
                currRIP = skip_next_rip
                stepsLeft -= 10
                continue
            print(f"[-] Emu stopped: {e} at RIP = {hex(uc.reg_read(UC_X86_REG_RIP))}")
            break

    return None, 0, b""






#object info

def dumpDrvObj(uc, drvObjAddy):
    print("\n" + "=" * 50)
    print("[+] DRIVER_OBJECT Dump:")
    
    unloadAddy = struct.unpack("<Q", uc.mem_read(drvObjAddy + 0x68, 8))[0]
    if unloadAddy != 0:
        print(f"    {'DriverUnload':<32}       : {hex(unloadAddy)} ({idc.get_func_name(unloadAddy)})")

    mjStruct = uc.mem_read(drvObjAddy + 0x70, 28 * 8)
    mjArray = struct.unpack("<28Q", mjStruct)

    for i, ptr in enumerate(mjArray):
        if ptr != 0:
            func_name = idc.get_func_name(ptr) or "unknown"
            print(f"    {IRP_MJ_NAMES[i]:<32} (0x{i:02X}): {hex(ptr)} ({func_name})")


    devicePtr = struct.unpack("<Q", uc.mem_read(drvObjAddy + 8, 8))[0]
    deviceExt = struct.unpack("<Q", uc.mem_read(drvObjAddy + 0x40, 8))[0]

    print("=" * 50 + "\n")



def dumpDevObj(uc, drvObjAddy):
    print("\n" + "=" * 50)
    print("[+] DEVICE_OBJECT Dump:")

    currDev = struct.unpack("<Q", uc.mem_read(drvObjAddy + 0x08, 8))[0]
    if currDev == 0:
        print("    DriverObject->DeviceObject == NULL")
        print("=" * 50 + "\n")
        return

    alreadyDumped = set()
    i = 0

    while currDev != 0 and currDev not in alreadyDumped:
        alreadyDumped.add(currDev)
        try:
            nextDev = struct.unpack("<Q", uc.mem_read(currDev + 0x10, 8))[0]
            flags = struct.unpack("<I", uc.mem_read(currDev + 0x30, 4))[0]
            characteristics = struct.unpack("<I", uc.mem_read(currDev + 0x34, 4))[0]
            extAddy = struct.unpack("<Q", uc.mem_read(currDev + 0x40, 8))[0]
            devType = struct.unpack("<I", uc.mem_read(currDev + 0x48, 4))[0]
            stackSize = uc.mem_read(currDev + 0x4C, 1)[0]
        except UcError as e:
            print(f"    [-] DEVICE_OBJECT read failed ({hex(currDev)}). Err: {e}")
            break

        savedData = created_devices.get(currDev, {})
        devName = savedData.get("name", "<None>")
        sddl = savedData.get("sddl", "<None>")
        extSize = savedData.get("ext_size", 0)
        links = ", ".join(savedData.get("sym_links", [])) or "<None>"
        typeName = FILE_DEVICE_TYPES.get(devType, "UNKNOWN")

        print(f"  {f'[Device {i}]':<22}: {hex(currDev)} (NextDevice: {hex(nextDev)})")
        print(f"    {'DeviceName':<20}: {devName}")
        print(f"    {'SymbolicLinks':<20}: {links}")
        print(f"    {'DeviceType':<20}: {hex(devType)} ({typeName})")
        print(f"    {'Characteristics':<20}: {hex(characteristics)}")
        print(f"    {'Flags':<20}: {hex(flags)}")
        print(f"    {'StackSize':<20}: {hex(stackSize)}")
        print(f"    {'DeviceExtension':<20}: {hex(extAddy)} (AllocSize: {hex(extSize)})")
        print(f"    {'SDDL':<20}: {sddl}")

        if extAddy != 0:
            try:
                extQwords = struct.unpack("<4Q", uc.mem_read(extAddy, 32))
                qwordStr = " ".join(f"{q:#018x}" for q in extQwords)
                print(f"    {'ExtData[0..3]':<20}: {qwordStr}")
            except UcError:
                pass

        currDev = nextDev
        i += 1

    print("=" * 50 + "\n")


def trackRegStorage(start, reg = "rax", maxInstr = 15):
    """
    walks forward from start and tracks where reg is stored in global memory.
    useful for dynamic imports. could add push and xor handling
    """
    startReg = ida_idp.str2reg(reg)
    followedRegs = {startReg}
    addy = start

    for i in range(maxInstr):
        instr = ida_ua.insn_t()
        instrSize = ida_ua.decode_insn(instr, addy)
        if instrSize <= 0:
            break

        mnem = instr.get_canon_mnem()

        #stop when hitting these instructions
        if mnem in ("call", "jmp", "ret", "retn"):
            break

        #mov handler. will add or remove a followed register or return if saved to a global value
        if mnem == "mov":
            dst = instr.Op1
            src = instr.Op2

            #mov cs:qword_1234, <reg> - found global dest
            if dst.type == ida_ua.o_mem and src.type == ida_ua.o_reg:
                if src.reg in followedRegs:
                    return dst.addr

            #mov <reg1>, <reg2> - add or remove from followedRegs
            elif dst.type == ida_ua.o_reg and src.type == ida_ua.o_reg:
                if src.reg in followedRegs: #moved to new reg
                    followedRegs.add(dst.reg)
                else: #followed reg overwritten
                    followedRegs.discard(dst.reg)

            #mov <reg>, <other> - reg overwritten
            elif dst.type == ida_ua.o_reg:
                followedRegs.discard(dst.reg)

        #discard reg if anything else (add, sub, xor, lea, pop...)
        elif mnem not in ("test", "cmp") and instr.Op1.type == ida_ua.o_reg:
            followedRegs.discard(instr.Op1.reg)

        #stop if list is empty
        if not followedRegs:
            break

        addy += instrSize

    return None





#object setup

def createFakeDev(uc, drvObj, extSize, devType, characteristics, devName = "<None>", sddl = "<None>"):

    """
    creates a fake device, adds it to created_devices and writes it to drvObj->DeviceObject if empty
    """

    global next_heap_addy, created_devices

    devObjAddy = next_heap_addy

    #alloc for DEVICE_OBJECT (0x150) + DeviceExtension
    allocExtSize = max(extSize, 0x200)

    extAddy = next_heap_addy + 0x200
    next_heap_addy += ((0x200 + allocExtSize + 0xFFF) & ~0xFFF)

    uc.mem_write(devObjAddy, b"\x00" * 0x200)
    uc.mem_write(extAddy, b"\x00" * allocExtSize)

    uc.mem_write(devObjAddy + 0x00, struct.pack("<H", 0x0003)) #Type = IO_TYPE_DEVICE
    uc.mem_write(devObjAddy + 0x02, struct.pack("<H", 0x0150)) #Size = 0x150
    uc.mem_write(devObjAddy + 0x08, struct.pack("<Q", drvObj)) #DriverObject
    uc.mem_write(devObjAddy + 0x34, struct.pack("<I", characteristics)) #Characteristics
    uc.mem_write(devObjAddy + 0x40, struct.pack("<Q", extAddy)) #DeviceExtension
    uc.mem_write(devObjAddy + 0x48, struct.pack("<I", devType)) #DeviceType
    uc.mem_write(devObjAddy + 0x4C, struct.pack("<B", 1)) #StackSize = 1

    #write to drvObj->DeviceObject if it isnt already set
    currDev = struct.unpack("<Q", uc.mem_read(drvObj + 0x08, 8))[0]
    if currDev == 0:
        uc.mem_write(drvObj + 0x08, struct.pack("<Q", devObjAddy))

    #created_devices.append(devObjAddy)

    created_devices[devObjAddy] = {
        "name": devName,
        "sym_links": [],
        "sddl": sddl,
        "ext_size": extSize,}

    return devObjAddy











#uc hooks

def hook_mem_unmapped(uc, access, address, size, value, userData):

    """
    triggered when entering unmapped memory. attempts to skip the instruction accessing unmapped mem < 0xFFF or maps memory if above 0xFFF (page size)
    """

    global skip_next_rip
    allignedAddy = address & ~0xFFF #align
    rip = uc.reg_read(UC_X86_REG_RIP)
    
    if allignedAddy != 0: #if address > 0xFFF
        try:
            uc.mem_map(allignedAddy, 0x1000)
            return True
        except UcError:
            pass

    instructionSize = idc.get_item_size(rip)
    if instructionSize > 0: #if address < 0xFFF and instructionSize != 0
        #print(f"[!] Null or unmapped read RIP = {hex(rip)}, address = {hex(address)}")
        skip_next_rip = rip + instructionSize
        uc.emu_stop()
    return False


def hook_code(uc, address, size, userData):
    """
    handles function calls from driver
    """


    global next_dyn_hook, next_heap_addy
    funcCallArr = userData   

    if address in funcCallArr:
        funcName = funcCallArr[address]
        print(f"[*] {funcName} called")
        
        if any(fn in funcName for fn in ["MmGetSystemRoutineAddress", "FltGetRoutineAddress"]):
            rcx = uc.reg_read(UC_X86_REG_RCX)
            if "FltGetRoutineAddress" in funcName:
                importName = readCStr(uc, rcx)
            else:
                importName = readUniStr(uc, rcx)
            print(f"    - {funcName}(\"{importName}\")")
            
            importAddy = next_dyn_hook
            next_dyn_hook += 8
            uc.mem_write(importAddy, b"\xC3")

            #save the import for future calls
            funcCallArr[importAddy] = importName

            #cleanup and return
            rsp = uc.reg_read(UC_X86_REG_RSP)
            retAddy = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RAX, importAddy)
            uc.reg_write(UC_X86_REG_RIP, retAddy)

            #track if the import gets saved anywhere
            storedAddy = trackRegStorage(retAddy, "rax", 15)
            storageName = "BADADDR"

            if storedAddy != None:
                storageName = idc.get_name(storedAddy) or f"qword_{storedAddy:X}"

                if RENAME_DYNAMIC_IMPORTS:
                    idc.set_name(storedAddy, importName, idc.SN_NOWARN | idc.SN_NOCHECK)
                    print(f"Renamed {storageName} to {importName}")

                print(f"{importName} written to {storageName}(qword_{storedAddy:X})") 

            return





        #also supports ExAllocatePool2
        if "ExAllocatePool" in funcName:
            allocSize = uc.reg_read(UC_X86_REG_RDX)
            allocAddy = next_heap_addy
            next_heap_addy += ((allocSize if allocSize > 0 else 0x1000) + 0xFFF) & ~0xFFF
            print(f"    - Allocated {hex(allocSize)} bytes at {hex(allocAddy)}")
            
            rsp = uc.reg_read(UC_X86_REG_RSP)
            retAddy = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RAX, allocAddy)
            uc.reg_write(UC_X86_REG_RIP, retAddy)
            return


        if any(fn in funcName for fn in ["memcpy", "memmove", "RtlCopyMemory"]):
            rcx = uc.reg_read(UC_X86_REG_RCX) #dest
            rdx = uc.reg_read(UC_X86_REG_RDX) #src
            r8 = uc.reg_read(UC_X86_REG_R8)  #count
            if rcx != 0 and rdx != 0 and r8 > 0 and r8 < 0x100000: #prevents massive/broken allocs
                try:
                    data = uc.mem_read(rdx, r8)
                    uc.mem_write(rcx, bytes(data))
                except UcError:
                    pass





        if "RtlInitUnicodeString" in funcName:
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            srcStr = readWStr(uc, rdx)
            print(f"    - RtlInitUnicodeString({hex(rcx)}, \"{srcStr}\") srcAddress = {hex(rdx)}")
            
            if rcx != 0:
                strLen = len(srcStr.encode("utf-16le"))
                maxLen = strLen + 2 if rdx != 0 else 0 #\0\0
                unicodeStruct = struct.pack("<HHIQ", strLen, maxLen, 0, rdx)
                try:
                    uc.mem_write(rcx, unicodeStruct)
                except UcError as e:
                    print(f"    [!] RtlInitUnicodeString write failed. Err: {e}")


        if "RtlInitAnsiString" in funcName:
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            srcStr = readCStr(uc, rdx)
            print(f"    - RtlInitAnsiString({hex(rcx)}, \"{srcStr}\") srcAddress = {hex(rdx)}")
            
            if rcx != 0:
                strLen = len(srcStr.encode("utf-8"))
                maxLen = strLen + 1 if rdx != 0 else 0 #\0
                cstrStruct = struct.pack("<HHIQ", strLen, maxLen, 0, rdx)
                try:
                    uc.mem_write(rcx, cstrStruct)
                except UcError as e:
                    print(f"    [!] RtlInitAnsiString write failed. Err: {e}")


        if "RtlCompareUnicodeString" in funcName:
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            CaseInSensitive = uc.reg_read(UC_X86_REG_R8B) != 0

            src1 = readUniStr(uc, rcx)
            src2 = readUniStr(uc, rdx)

            print(f"    - RtlCompareUnicodeString(\"{src1}\", \"{src2}\", {CaseInSensitive})")

            if CaseInSensitive == 0:
                src1 = src1.lower()
                src2 = src2.lower()
                
            if src1 == src2:
                ret = 0
            elif src1 < src2:
                ret = 0xFFFFFFFF #-1
            else:
                ret = 1

            rsp = uc.reg_read(UC_X86_REG_RSP)
            retAddy = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RAX, ret)
            uc.reg_write(UC_X86_REG_RIP, retAddy)
            return



        if "IoCreateSymbolicLink" in funcName:
            rcx = uc.reg_read(UC_X86_REG_RCX)
            rdx = uc.reg_read(UC_X86_REG_RDX)
            symLink = readUniStr(uc, rcx)
            devName = readUniStr(uc, rdx)
            
            print("[+] IoCreateSymbolicLink")
            print(f"    SymbolicLinkName (RCX): {symLink}")
            print(f"    DeviceName       (RDX): {devName}")

            for info in created_devices.values():
                if info["name"].lower() == devName.lower():
                    info["sym_links"].append(symLink)




        #IoCreateDevice, IoCreateDeviceSecure, WdmlibIoCreateDeviceSecure
        if "IoCreateDevice" in funcName:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            drvObj = uc.reg_read(UC_X86_REG_RCX)
            extSize = uc.reg_read(UC_X86_REG_EDX)
            devNamePtr = uc.reg_read(UC_X86_REG_R8)
            devType = uc.reg_read(UC_X86_REG_R9D)
            characteristics = struct.unpack("<I", uc.mem_read(rsp + 0x28, 4))[0]

            devName = readUniStr(uc, devNamePtr) if devNamePtr else "<None>"

            isSec = "Secure" in funcName
            sddlStr = "<None>"
            if isSec:
                sddlPtr = struct.unpack("<Q", uc.mem_read(rsp + 0x38, 8))[0]
                sddlStr = readUniStr(uc, sddlPtr) if sddlPtr else "<NULL>"
                print(f"    - DefaultSDDLString ({hex(sddlPtr)}): {sddlStr}")


            fakeDevObj = createFakeDev(uc, drvObj, extSize, devType, characteristics, devName, sddlStr)            
            print(f"    - Fake DEVICE_OBJECT created {hex(fakeDevObj)} (\"{devName}\", extSize = {hex(extSize)})")

            devExtOffset = 0x48 if isSec else 0x38 #due to sddl and guid taking up space
            devExtPtr = struct.unpack("<Q", uc.mem_read(rsp + devExtOffset, 8))[0]
            if devExtPtr != 0:
                uc.mem_write(devExtPtr, struct.pack("<Q", fakeDevObj))

            

        if "IofCompleteRequest" in funcName:
            rcx = uc.reg_read(UC_X86_REG_RCX) #PIRP
            if rcx != 0:
                IoStatus = struct.unpack("<Q", uc.mem_read(rcx + 0x30, 8))[0] & 0xFFFFFFFF #uint64 to 32
                IoInformation = struct.unpack("<Q", uc.mem_read(rcx + 0x38, 8))[0]
                print(f"    - IofCompleteRequest(IRP* = {hex(rcx)}, Status = {hex(IoStatus)}, Info = {hex(IoInformation)})")
            else:
                print(f"    [-] IofCompleteRequest failed. Null rcx")

            rsp = uc.reg_read(UC_X86_REG_RSP)
            retAddy = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, retAddy)
            return

        
        #always true
        if "SeSinglePrivilegeCheck" in funcName:
            print(f"    - SeSinglePrivilegeCheck returning true")
            rsp = uc.reg_read(UC_X86_REG_RSP)
            retAddy = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RAX, 1)
            uc.reg_write(UC_X86_REG_RIP, retAddy)
            return




        #normal ret with STATUS_SUCCESS
        rsp = uc.reg_read(UC_X86_REG_RSP)
        retAddy = struct.unpack("<Q", uc.mem_read(rsp, 8))[0]
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RAX, 0)
        uc.reg_write(UC_X86_REG_RIP, retAddy)








#main uc logic

def emulateDriver():
    global next_heap_addy, next_dyn_hook, skip_next_rip, created_devices
    next_heap_addy = HEAP_BASE
    next_dyn_hook = API_HOOK_BASE + 0x8000
    created_devices = {}



    drvEntry = idc.get_name_ea_simple("DriverEntry")
    if drvEntry == idc.BADADDR:
        #drvEntry = idaapi.get_inf_structure().start_ea
        #drvEntry = 0x40018000
        for i, ord, address, name in idautils.Entries():
            if name in ("DriverEntry", "GsDriverEntry", "start"):
                drvEntry = address
    if drvEntry == idc.BADADDR:
        print("[-] Could not locate DriverEntry.")
        return

    print(f"[*] Starting emu at: {hex(drvEntry)}")
    uc = Uc(UC_ARCH_X86, UC_MODE_64)



    #mapping all sections into memory
    mappedPages = set()
    for secAddy in idautils.Segments():
        secStart = idc.get_segm_start(secAddy)
        secEnd = idc.get_segm_end(secAddy)
        alignedStart = secStart & ~0xFFF
        alignedEnd = (secEnd + 0xFFF) & ~0xFFF

        #map each aligned page
        for page in range(alignedStart, alignedEnd, 0x1000):
            if page not in mappedPages:
                try:
                    uc.mem_map(page, 0x1000)
                    mappedPages.add(page)
                except UcError:
                    pass
        data = idaapi.get_bytes(secStart, secEnd - secStart)
        if data: #copy data from binary into mapped mem
            uc.mem_write(secStart, data)

    #map stack, objects, segments
    uc.mem_map(STACK_ADDRESS, STACK_SIZE)
    uc.mem_map(FAKE_DRIVER_OBJ, 0x2000)
    uc.mem_write(FAKE_DRIVER_OBJ + 0x30, struct.pack("<Q", FAKE_DRIVER_OBJ + 0x400))
    uc.mem_map(API_HOOK_BASE, 0x10000)
    uc.mem_map(HEAP_BASE, 0x100000)
    uc.mem_map(GS_BASE, 0x2000)

    #setting gs
    uc.reg_write(UC_X86_REG_GS_BASE, GS_BASE)



    #creating a fake registry entry and copying it
    regPath = "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\DriverEmu".encode("utf-16le")
    regAddy = FAKE_REG_PATH + 0x20
    uc.mem_write(regAddy, regPath)
    uc.mem_write(FAKE_REG_PATH, struct.pack("<HHIQ", len(regPath), len(regPath) + 2, 0, regAddy))



    #init RSP 
    rsp = STACK_ADDRESS + STACK_SIZE - 0x100 
    uc.mem_write(rsp, struct.pack("<Q", API_HOOK_BASE)) 
    uc.reg_write(UC_X86_REG_RSP, rsp) 



    #DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING)
    uc.reg_write(UC_X86_REG_RCX, FAKE_DRIVER_OBJ)
    uc.reg_write(UC_X86_REG_RDX, FAKE_REG_PATH)

    #import from IAT
    funcCallArr = {}
    hookAddy = API_HOOK_BASE + 8
    
    def importCB(address, name, ord):
        nonlocal hookAddy
        if name:
            uc.mem_write(address, struct.pack("<Q", hookAddy))
            uc.mem_write(hookAddy, b"\xC3")
            funcCallArr[hookAddy] = name
            hookAddy += 8
        return True

    for i in range(idaapi.get_import_module_qty()):
        idaapi.enum_import_names(i, importCB)




    uc.hook_add(UC_HOOK_CODE, hook_code, user_data = funcCallArr)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hook_mem_unmapped)




    currRip = drvEntry
    stepsLeft = MAX_EMU_STEPS

    while stepsLeft > 0:
        skip_next_rip = None
        try:
            uc.emu_start(currRip, API_HOOK_BASE, count=stepsLeft)
            break  # Clean exit or stopped intentionally
        except UcError as e:
            if skip_next_rip is not None:
                currRip = skip_next_rip
                stepsLeft -= 10
                continue
            print(f"[-] Emu stopped RIP = {hex(uc.reg_read(UC_X86_REG_RIP))} Err: {e}")
            break



    dumpDrvObj(uc, FAKE_DRIVER_OBJ)
    dumpDevObj(uc, FAKE_DRIVER_OBJ)

    devObj = next(iter(created_devices)) if created_devices else createFakeDev(uc, FAKE_DRIVER_OBJ, 0x200, 0x22, 0)
    
    print(f"\n\n[+] Calling IRP_MJ_CREATE")
    sendIRP(uc, FAKE_DRIVER_OBJ, devObj, mjFunc = 0x00)


    print(f"\n\n[+] Calling DeviceIoControl")
    try:
        #iomap
        status, outSize, outBytes = sendDeviceIoControl(
            uc,
            FAKE_DRIVER_OBJ,
            devObj,
            iocltCode = 0x830020D8,
            bytesIn = struct.pack("<IIQ", 0, 0, 0),
            outBytesLen = 16,
        )    
    except:
        pass


if __name__ == "__main__":
    emulateDriver()
    #print(unicorn.__version__) 
