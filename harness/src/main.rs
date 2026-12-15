//! veh-testcases: ground truth for the windows.exceptionhooks Volatility 3 plugin.
//!
//! Registers vectored exception (VEH) and vectored continue (VCH) handlers whose
//! code lives in different kinds of memory, then walks ntdll!LdrpVectorHandlerList
//! from inside the process and prints everything as JSON lines:
//!   - the process cookie and the PEB CrossProcessFlags
//!   - where the list heads are (RVA inside ntdll)
//!   - every entry, its encoded pointer, the decoded pointer (formula and DecodePointer)
//!   - the entry layout it discovered (where the encoded handler sits)
//!   - the first bytes of every handler (test input for the static analyzer)
//!
//! With --wait it blocks so memory can be acquired and compared with the plugin output.
//!
//! Usage:
//!   veh-testcases.exe [modes] [--wait] [--stomp-dll NAME]
//!   modes = comma-separated list of (default: image,vch):
//!     image      VEH whose handler is a normal function in this EXE's .text
//!     vch        vectored *continue* handler in this EXE's .text
//!     ctxwrite   VEH in .text that rewrites CONTEXT.Rip/Rax/Dr7 like a patchless
//!                bypass, for a private exception code that is never raised
//!     vch-remove register + remove a VCH and report what happens to PEB.ProcessUsingVCH
//!     private    VEH whose handler is a tiny stub in VirtualAlloc'd RX memory (unbacked)
//!     stomp      VEH whose handler is a stub written over the entry point of a DLL
//!                mapped with DONT_RESOLVE_DLL_REFERENCES (default uxtheme.dll)
//!
//! No handler ever handles a real exception. Run `private` and `stomp` only in a lab VM:
//! they look like malware and an EDR may alert on them.
//! Build for x64 (default) or 32-bit (`--target i686-pc-windows-msvc`) to test WoW64.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::io::Read;
use std::sync::atomic::{AtomicU32, Ordering};

type PVOID = *mut c_void;
type HANDLE = *mut c_void;
type HMODULE = *mut c_void;
type VehFn = unsafe extern "system" fn(*mut c_void) -> i32;
type NtQipFn = unsafe extern "system" fn(HANDLE, u32, PVOID, u32, *mut u32) -> i32;

const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;
const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;
const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x2;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x4;
const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_COOKIE_CLASS: u32 = 36;

const PTR: usize = std::mem::size_of::<usize>();
#[cfg(target_pointer_width = "64")]
const ARCH: &str = "x64";
#[cfg(target_pointer_width = "32")]
const ARCH: &str = "x86";

// PEB->CrossProcessFlags: bit 2 = ProcessUsingVEH, bit 3 = ProcessUsingVCH
#[cfg(target_pointer_width = "64")]
const PEB_CROSS_PROCESS_FLAGS: usize = 0x50;
#[cfg(target_pointer_width = "32")]
const PEB_CROSS_PROCESS_FLAGS: usize = 0x28;

// xor eax, eax ; ret   (x64)       xor eax, eax ; ret 4   (x86 stdcall, one argument)
#[cfg(target_arch = "x86_64")]
const STUB: &[u8] = &[0x31, 0xC0, 0xC3];
#[cfg(target_arch = "x86")]
const STUB: &[u8] = &[0x31, 0xC0, 0xC2, 0x04, 0x00];

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: PVOID,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn AddVectoredExceptionHandler(first: u32, handler: VehFn) -> PVOID;
    fn AddVectoredContinueHandler(first: u32, handler: VehFn) -> PVOID;
    fn RemoveVectoredContinueHandler(handle: PVOID) -> u32;
    fn EncodePointer(p: PVOID) -> PVOID;
    fn DecodePointer(p: PVOID) -> PVOID;
    fn GetModuleHandleW(name: *const u16) -> HMODULE;
    fn GetModuleHandleExW(flags: u32, addr: *const u16, module: *mut HMODULE) -> i32;
    fn GetModuleFileNameW(module: HMODULE, buf: *mut u16, size: u32) -> u32;
    fn GetProcAddress(module: HMODULE, name: *const u8) -> PVOID;
    fn GetCurrentProcess() -> HANDLE;
    fn GetCurrentProcessId() -> u32;
    fn VirtualAlloc(addr: PVOID, size: usize, ty: u32, prot: u32) -> PVOID;
    fn VirtualProtect(addr: PVOID, size: usize, newp: u32, oldp: *mut u32) -> i32;
    fn FlushInstructionCache(h: HANDLE, addr: *const c_void, size: usize) -> i32;
    fn LoadLibraryExW(name: *const u16, file: HANDLE, flags: u32) -> HMODULE;
    fn GetLastError() -> u32;
    fn SetUnhandledExceptionFilter(filter: VehFn) -> PVOID;
}

/// Top-level exception filter. Never called.
#[inline(never)]
unsafe extern "system" fn ueh_filter(_info: *mut c_void) -> i32 {
    HITS_VEH.fetch_add(4, Ordering::Relaxed);
    EXCEPTION_CONTINUE_SEARCH
}

/// (rva, virtual size) of every writable section of a loaded image.
unsafe fn writable_sections(base: usize) -> Vec<(usize, usize)> {
    let nt = base + read_u32(base + 0x3C) as usize;
    let count = std::ptr::read_volatile((nt + 6) as *const u16) as usize;
    let optional_size = std::ptr::read_volatile((nt + 0x14) as *const u16) as usize;
    let first = nt + 0x18 + optional_size;
    (0..count)
        .filter_map(|i| {
            let s = first + i * 40;
            let characteristics = read_u32(s + 36);
            (characteristics & 0x8000_0000 != 0).then(|| (read_u32(s + 12) as usize, read_u32(s + 8) as usize))
        })
        .collect()
}

/// RVAs inside `base`'s writable sections that hold exactly `value`.
unsafe fn find_value(base: usize, value: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    for (rva, size) in writable_sections(base) {
        for off in (0..size.saturating_sub(PTR - 1)).step_by(PTR) {
            if read_ptr(base + rva + off) == value {
                hits.push(rva + off);
            }
        }
    }
    hits
}

static HITS_VEH: AtomicU32 = AtomicU32::new(0);
static HITS_VCH: AtomicU32 = AtomicU32::new(0);

#[inline(never)]
unsafe extern "system" fn image_veh(_info: *mut c_void) -> i32 {
    HITS_VEH.fetch_add(1, Ordering::Relaxed);
    EXCEPTION_CONTINUE_SEARCH
}

#[inline(never)]
unsafe extern "system" fn image_vch(_info: *mut c_void) -> i32 {
    HITS_VCH.fetch_add(2, Ordering::Relaxed);
    EXCEPTION_CONTINUE_SEARCH
}

/// Private exception code that is never raised, so the CONTEXT writes never run.
const INERT_CODE: u32 = 0xE056_4548; // 'VEH'

/// Patchless-bypass shape: Rip/Eip += 1, Rax/Eax = 0, Dr7 = 0.
/// Gives the static analyzer real compiler output.
#[inline(never)]
unsafe extern "system" fn ctxwrite_veh(info: *mut c_void) -> i32 {
    // EXCEPTION_POINTERS { PEXCEPTION_RECORD ExceptionRecord; PCONTEXT ContextRecord; }
    let record = *(info as *const *const u32);
    let ctx = *((info as *const *mut u8).add(1));
    if std::ptr::read_volatile(record) == INERT_CODE {
        #[cfg(target_arch = "x86_64")]
        {
            *(ctx.add(0xF8) as *mut u64) += 1; // CONTEXT.Rip
            *(ctx.add(0x78) as *mut u64) = 0; // CONTEXT.Rax
            *(ctx.add(0x70) as *mut u64) = 0; // CONTEXT.Dr7
        }
        #[cfg(target_arch = "x86")]
        {
            *(ctx.add(0xB8) as *mut u32) += 1; // CONTEXT.Eip
            *(ctx.add(0xB0) as *mut u32) = 0; // CONTEXT.Eax
            *(ctx.add(0x18) as *mut u32) = 0; // CONTEXT.Dr7
        }
        return -1; // EXCEPTION_CONTINUE_EXECUTION
    }
    EXCEPTION_CONTINUE_SEARCH
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn hex(v: usize) -> String {
    format!("\"{v:#x}\"")
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

unsafe fn read_ptr(addr: usize) -> usize {
    std::ptr::read_volatile(addr as *const usize)
}

unsafe fn read_u32(addr: usize) -> u32 {
    std::ptr::read_volatile(addr as *const u32)
}

/// SizeOfImage sits at the same offset in PE32 and PE32+ optional headers.
unsafe fn module_size(base: usize) -> usize {
    let nt = base + read_u32(base + 0x3C) as usize;
    read_u32(nt + 0x18 + 0x38) as usize
}

unsafe fn entry_point(base: usize) -> usize {
    let nt = base + read_u32(base + 0x3C) as usize;
    base + read_u32(nt + 0x18 + 0x10) as usize
}

/// RtlDecodePointer, re-implemented: rotate left by (cookie & 0x3F) [x64] or
/// (cookie & 0x1F) [x86], then XOR with the cookie.
fn decode(encoded: usize, cookie: u32) -> usize {
    #[cfg(target_pointer_width = "64")]
    {
        let c = cookie as u64;
        ((encoded as u64).rotate_left((c & 0x3F) as u32) ^ c) as usize
    }
    #[cfg(target_pointer_width = "32")]
    {
        let c = cookie;
        ((encoded as u32).rotate_left(c & 0x1F) ^ c) as usize
    }
}

unsafe fn module_of(addr: usize) -> String {
    let mut hmod: HMODULE = std::ptr::null_mut();
    let ok = GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        addr as *const u16,
        &mut hmod,
    );
    if ok == 0 {
        return "<unbacked>".into();
    }
    let mut buf = [0u16; 520];
    let n = GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) as usize;
    // basename only: full paths contain the user name
    let path = String::from_utf16_lossy(&buf[..n]);
    let base = path.rsplit('\\').next().unwrap_or(&path).to_string();
    format!("{}+{:#x}", base, addr - hmod as usize)
}

unsafe fn nt_query_information_process() -> NtQipFn {
    let ntdll = GetModuleHandleW(wide("ntdll.dll").as_ptr());
    let p = GetProcAddress(ntdll, b"NtQueryInformationProcess\0".as_ptr());
    assert!(!p.is_null(), "NtQueryInformationProcess not found");
    std::mem::transmute::<PVOID, NtQipFn>(p)
}

unsafe fn peb_address(ntqip: NtQipFn) -> usize {
    let mut pbi: ProcessBasicInformation = std::mem::zeroed();
    let mut ret = 0u32;
    let st = ntqip(
        GetCurrentProcess(),
        PROCESS_BASIC_INFORMATION_CLASS,
        &mut pbi as *mut _ as PVOID,
        std::mem::size_of::<ProcessBasicInformation>() as u32,
        &mut ret,
    );
    assert!(st >= 0, "ProcessBasicInformation query failed: {st:#x}");
    pbi.peb_base_address as usize
}

unsafe fn code_hex(addr: usize, len: usize) -> String {
    let bytes = std::slice::from_raw_parts(addr as *const u8, len);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

unsafe fn write_code(target: usize, code: &[u8]) {
    let mut old = 0u32;
    assert!(VirtualProtect(target as PVOID, code.len(), PAGE_READWRITE, &mut old) != 0);
    std::ptr::copy_nonoverlapping(code.as_ptr(), target as *mut u8, code.len());
    let mut tmp = 0u32;
    assert!(VirtualProtect(target as PVOID, code.len(), old, &mut tmp) != 0);
    FlushInstructionCache(GetCurrentProcess(), target as *const c_void, code.len());
}

struct Ours {
    label: String,
    kind: &'static str,
    entry: usize,
    handler: usize,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let modes = args
        .iter()
        .find(|a| !a.starts_with("--") && !a.ends_with(".dll"))
        .cloned()
        .unwrap_or_else(|| "image,vch".into());
    let wait = args.iter().any(|a| a == "--wait");
    let stomp_dll = args
        .iter()
        .position(|a| a == "--stomp-dll")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| "uxtheme.dll".into());

    unsafe {
        let ntqip = nt_query_information_process();
        let mut cookie = 0u32;
        let mut ret = 0u32;
        let st = ntqip(
            GetCurrentProcess(),
            PROCESS_COOKIE_CLASS,
            &mut cookie as *mut u32 as PVOID,
            4,
            &mut ret,
        );
        assert!(st >= 0, "ProcessCookie query failed: {st:#x}");

        let ntdll_base = GetModuleHandleW(wide("ntdll.dll").as_ptr()) as usize;
        let ntdll_size = module_size(ntdll_base);
        let in_ntdll = |a: usize| a >= ntdll_base && a < ntdll_base + ntdll_size;

        // register handlers
        let mut ours: Vec<Ours> = Vec::new();
        for mode in modes.split(',').map(str::trim).filter(|m| !m.is_empty()) {
            match mode {
                "image" => {
                    let e = AddVectoredExceptionHandler(1, image_veh) as usize;
                    ours.push(Ours { label: "image".into(), kind: "VEH", entry: e, handler: image_veh as *const () as usize });
                }
                "vch" => {
                    let e = AddVectoredContinueHandler(1, image_vch) as usize;
                    ours.push(Ours { label: "vch".into(), kind: "VCH", entry: e, handler: image_vch as *const () as usize });
                }
                "ctxwrite" => {
                    let e = AddVectoredExceptionHandler(1, ctxwrite_veh) as usize;
                    ours.push(Ours { label: "ctxwrite".into(), kind: "VEH", entry: e, handler: ctxwrite_veh as *const () as usize });
                }
                "vch-remove" => {
                    // check whether ntdll clears PEB.ProcessUsingVCH once the list is empty
                    let peb = peb_address(ntqip);
                    let before = read_u32(peb + PEB_CROSS_PROCESS_FLAGS);
                    let h = AddVectoredContinueHandler(1, image_vch);
                    let during = read_u32(peb + PEB_CROSS_PROCESS_FLAGS);
                    let removed = RemoveVectoredContinueHandler(h);
                    let after = read_u32(peb + PEB_CROSS_PROCESS_FLAGS);
                    println!(
                        "{{\"type\":\"flag_test\",\"list\":\"VCH\",\"bit\":3,\"before\":{},\"during\":{},\"after_remove\":{},\"remove_ok\":{}}}",
                        before & (1 << 3) != 0, during & (1 << 3) != 0, after & (1 << 3) != 0, removed != 0
                    );
                }
                "private" => {
                    let mem = VirtualAlloc(std::ptr::null_mut(), 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) as usize;
                    assert!(mem != 0, "VirtualAlloc failed: {}", GetLastError());
                    std::ptr::copy_nonoverlapping(STUB.as_ptr(), mem as *mut u8, STUB.len());
                    let mut old = 0u32;
                    assert!(VirtualProtect(mem as PVOID, 0x1000, PAGE_EXECUTE_READ, &mut old) != 0);
                    FlushInstructionCache(GetCurrentProcess(), mem as *const c_void, STUB.len());
                    let f: VehFn = std::mem::transmute::<usize, VehFn>(mem);
                    let e = AddVectoredExceptionHandler(1, f) as usize;
                    ours.push(Ours { label: "private".into(), kind: "VEH", entry: e, handler: mem });
                }
                "stomp" => {
                    let base = LoadLibraryExW(wide(&stomp_dll).as_ptr(), std::ptr::null_mut(), DONT_RESOLVE_DLL_REFERENCES) as usize;
                    assert!(base != 0, "LoadLibraryExW({stomp_dll}) failed: {}", GetLastError());
                    let target = entry_point(base);
                    write_code(target, STUB);
                    let f: VehFn = std::mem::transmute::<usize, VehFn>(target);
                    let e = AddVectoredExceptionHandler(1, f) as usize;
                    ours.push(Ours { label: format!("stomp:{stomp_dll}"), kind: "VEH", entry: e, handler: target });
                }
                "ueh" => {
                    // find kernelbase's top-level filter slot and its encoding
                    let kernelbase = GetModuleHandleW(wide("kernelbase.dll").as_ptr()) as usize;
                    let previous = SetUnhandledExceptionFilter(ueh_filter) as usize;
                    let handler = ueh_filter as *const () as usize;
                    let encoded = EncodePointer(handler as PVOID) as usize;
                    let enc_hits: Vec<String> = find_value(kernelbase, encoded).into_iter().map(hex).collect();
                    let raw_hits: Vec<String> = find_value(kernelbase, handler).into_iter().map(hex).collect();
                    let setuef = GetProcAddress(kernelbase as HMODULE, b"SetUnhandledExceptionFilter\0".as_ptr()) as usize;
                    println!(
                        "{{\"type\":\"ueh\",\"kernelbase_base\":{},\"handler\":{},\"previous\":{},\"encode_pointer\":{},\"encoded_hits_rva\":[{}],\"raw_hits_rva\":[{}],\"setuef_rva\":{},\"setuef_code\":{}}}",
                        hex(kernelbase), hex(handler), hex(previous), hex(encoded),
                        enc_hits.join(","), raw_hits.join(","),
                        hex(setuef - kernelbase), json_str(&code_hex(setuef, 0x80))
                    );
                }
                other => eprintln!("[!] unknown mode '{other}' (use image, vch, ctxwrite, vch-remove, ueh, private, stomp)"),
            }
        }

        // KiUserExceptionDispatcher
        let kiued = GetProcAddress(ntdll_base as HMODULE, b"KiUserExceptionDispatcher\0".as_ptr()) as usize;
        if kiued != 0 {
            // x64: `mov rax, [rip+disp32]` loads the pointer it calls when set
            let code = std::slice::from_raw_parts(kiued as *const u8, 16);
            let slot = code
                .windows(3)
                .position(|w| w == [0x48, 0x8B, 0x05])
                .filter(|&i| i <= 8)
                .map(|i| {
                    let disp = i32::from_le_bytes([code[i + 3], code[i + 4], code[i + 5], code[i + 6]]);
                    (kiued as isize + i as isize + 7 + disp as isize) as usize
                });
            let (slot_rva, value) = match slot {
                Some(s) => (hex(s - ntdll_base), hex(read_ptr(s))),
                None => ("null".into(), "null".into()),
            };
            println!(
                "{{\"type\":\"dispatcher\",\"name\":\"KiUserExceptionDispatcher\",\"rva\":{},\"bytes\":{},\"pointer_slot_rva\":{slot_rva},\"pointer_value\":{value}}}",
                hex(kiued - ntdll_base), json_str(&code_hex(kiued, 0x20))
            );
        }

        // PEB flags
        let peb = peb_address(ntqip);
        let cpf = read_u32(peb + PEB_CROSS_PROCESS_FLAGS);

        println!(
            "{{\"type\":\"process\",\"pid\":{},\"arch\":\"{ARCH}\",\"cookie\":{},\"ntdll_base\":{},\"ntdll_size\":{},\"peb\":{},\"cross_process_flags\":{},\"process_using_veh\":{},\"process_using_vch\":{}}}",
            GetCurrentProcessId(), hex(cookie as usize), hex(ntdll_base), hex(ntdll_size), hex(peb), hex(cpf as usize),
            cpf & (1 << 2) != 0, cpf & (1 << 3) != 0
        );

        // find where the entry stores EncodePointer(handler)
        let mut handler_off: Option<usize> = None;
        for o in &ours {
            let expected = EncodePointer(o.handler as PVOID) as usize;
            let found = (0..0x40).step_by(PTR).find(|off| read_ptr(o.entry + off) == expected);
            println!(
                "{{\"type\":\"layout\",\"label\":{},\"entry\":{},\"encode_pointer\":{},\"found_at_offset\":{}}}",
                json_str(&o.label), hex(o.entry), hex(expected),
                found.map(hex).unwrap_or_else(|| "null".into())
            );
            if handler_off.is_none() {
                handler_off = found;
            }
        }
        let handler_off = handler_off.unwrap_or(if PTR == 8 { 0x20 } else { 0x10 });

        // find each list head: walk Flink until it lands inside ntdll
        let mut heads: Vec<(&'static str, usize)> = Vec::new();
        for kind in ["VEH", "VCH"] {
            if let Some(o) = ours.iter().find(|o| o.kind == kind) {
                let mut cur = o.entry;
                for _ in 0..4096 {
                    cur = read_ptr(cur);
                    if in_ntdll(cur) {
                        heads.push((kind, cur));
                        break;
                    }
                }
            }
        }
        for (kind, head) in &heads {
            // expected: LdrpVectorHandlerList = { lock, VEH list, lock, VCH list }
            let list_index = if *kind == "VEH" { 0 } else { 1 };
            let base_guess = head - PTR - list_index * 3 * PTR;
            println!(
                "{{\"type\":\"list\",\"kind\":\"{kind}\",\"head\":{},\"head_rva\":{},\"ldrp_vector_handler_list_rva_guess\":{}}}",
                hex(*head), hex(head - ntdll_base), hex(base_guess - ntdll_base)
            );
        }
        if let (Some(v), Some(c)) = (
            heads.iter().find(|h| h.0 == "VEH"),
            heads.iter().find(|h| h.0 == "VCH"),
        ) {
            println!(
                "{{\"type\":\"layout_check\",\"vch_head_minus_veh_head\":{},\"expected\":{}}}",
                hex(c.1.wrapping_sub(v.1)), hex(3 * PTR)
            );
        }

        // walk every list and print every entry
        let mut ok = 0;
        let mut total = 0;
        for (kind, head) in &heads {
            let mut cur = read_ptr(*head);
            let mut idx = 0;
            while cur != *head && idx < 4096 {
                let encoded = read_ptr(cur + handler_off);
                let decoded = decode(encoded, cookie);
                let decoded_api = DecodePointer(encoded as PVOID) as usize;
                let raw: Vec<String> = (0..handler_off / PTR + 1).map(|i| hex(read_ptr(cur + i * PTR))).collect();
                let label = ours
                    .iter()
                    .find(|o| o.entry == cur)
                    .map(|o| json_str(&o.label))
                    .unwrap_or_else(|| "null".into());
                let module = module_of(decoded);
                // only dump code we know is mapped: handlers inside a loaded module
                let code = if module != "<unbacked>" || ours.iter().any(|o| o.handler == decoded) {
                    json_str(&code_hex(decoded, 0x80))
                } else {
                    "null".into()
                };
                println!(
                    "{{\"type\":\"entry\",\"kind\":\"{kind}\",\"index\":{idx},\"entry\":{},\"encoded\":{},\"decoded\":{},\"decoded_api\":{},\"formula_matches_api\":{},\"module\":{},\"ours\":{label},\"raw\":[{}],\"code\":{code}}}",
                    hex(cur), hex(encoded), hex(decoded), hex(decoded_api), decoded == decoded_api,
                    json_str(&module), raw.join(",")
                );
                total += 1;
                if decoded == decoded_api {
                    ok += 1;
                }
                cur = read_ptr(cur);
                idx += 1;
            }
        }
        eprintln!("[+] {ARCH} pid {} | cookie {cookie:#010x} | {ok}/{total} entries: formula == DecodePointer", GetCurrentProcessId());

        if wait {
            eprintln!("[+] handlers registered. Acquire memory now, then press Enter to exit.");
            let _ = std::io::stdin().read(&mut [0u8; 1]);
        }
        // keep the statics referenced
        std::hint::black_box((HITS_VEH.load(Ordering::Relaxed), HITS_VCH.load(Ordering::Relaxed)));
    }
}
