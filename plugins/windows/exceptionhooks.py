# SPDX-License-Identifier: MIT
"""windows.exceptionhooks: exception handling hooks in a Windows memory image.

Per process:
  * VEH and VCH handlers from ntdll!LdrpVectorHandlerList, native and WoW64
  * PEB / PEB32 CrossProcessFlags compared with the list contents
  * the unhandled exception filter (kernelbase!BasepCurrentTopLevelFilter)
  * KiUserExceptionDispatcher: first bytes compared across processes, and on x64
    the pointer it calls before any handler (ntdll!Wow64PrepareForException)
  * the process instrumentation callback
  * --debug-registers: armed hardware breakpoints, read from KTHREAD.TrapFrame
  * --analyze (needs capstone): CONTEXT fields each handler writes, and whether it
    can return EXCEPTION_CONTINUE_EXECUTION

Based on Case et al., "Defeating EDR Evading Malware with Memory Forensics"
(DEF CON 32, 2024). `paper_baseline` approximates the register check described there.

Offsets verified on Windows 11 26200.9974, x64 and WoW64, with harness/veh-testcases.
"""

import logging
import ntpath
from typing import Dict, Generator, List, NamedTuple, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols.windows import pdbutil
from volatility3.plugins.windows import pe_symbols, pslist, threads, vadinfo

try:
    import capstone
    from capstone import x86 as cs_x86

    HAS_CAPSTONE = True
except ImportError:  # --analyze is optional
    HAS_CAPSTONE = False

vollog = logging.getLogger(__name__)

LIST_SYMBOL = "LdrpVectorHandlerList"
UEH_SYMBOL = "BasepCurrentTopLevelFilter"  # kernelbase
DISPATCHER = "KiUserExceptionDispatcher"  # ntdll
PROCESS_USING_VEH = 1 << 2
PROCESS_USING_VCH = 1 << 3
MAX_ENTRIES = 512
MAX_PEERS = 8
MAX_PDB_TRIES = 8  # per PDB, across all processes
CONSENSUS_BYTES = 32
CODE_BYTES = 0x400
IMAGE_EXTS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl", ".node", ".pyd")

# LdrpVectorHandlerList = { PSRWLOCK; LIST_ENTRY VEH; PSRWLOCK; LIST_ENTRY VCH }
# entry                 = { LIST_ENTRY; PVOID RefCount; ULONG; PVOID EncodedHandler }
LAYOUTS = {
    64: {"ptr": 8, "VEH": 0x08, "VCH": 0x20, "handler": 0x20, "peb_flags": 0x50},
    32: {"ptr": 4, "VEH": 0x04, "VCH": 0x10, "handler": 0x10, "peb_flags": 0x28},
}

# (offset, size, name) of CONTEXT fields an exception handler can rewrite
CONTEXT_FIELDS = {
    64: [(0x44, 4, "EFlags")]
    + [(0x48 + 8 * i, 8, f"Dr{i}") for i in range(4)]
    + [(0x68, 8, "Dr6"), (0x70, 8, "Dr7")]
    + [
        (0x78 + 8 * i, 8, name)
        for i, name in enumerate(
            ["Rax", "Rcx", "Rdx", "Rbx", "Rsp", "Rbp", "Rsi", "Rdi"]
            + [f"R{n}" for n in range(8, 16)]
        )
    ]
    + [(0xF8, 8, "Rip")],
    32: [(0x04 + 4 * i, 4, f"Dr{i}") for i in range(4)]
    + [(0x14, 4, "Dr6"), (0x18, 4, "Dr7")]
    + [
        (0x9C + 4 * i, 4, name)
        for i, name in enumerate(["Edi", "Esi", "Ebx", "Edx", "Ecx", "Eax", "Ebp", "Eip"])
    ]
    + [(0xC0, 4, "EFlags"), (0xC4, 4, "Esp")],
}

# Register set from Case et al. 2024, exact displacement match
PAPER_FIELDS = {
    64: {0x78: "Rax", 0x80: "Rcx", 0x98: "Rsp", 0xC8: "R10", 0xF8: "Rip"},
    32: {0xAC: "Ecx", 0xB0: "Eax", 0xB8: "Eip", 0xC4: "Esp"},
}

# Control flow, syscall arguments and breakpoints
INTERESTING = {
    "Rip", "Eip", "Rsp", "Esp", "Rax", "Eax", "Rcx", "Ecx", "R10",
    "Dr0", "Dr1", "Dr2", "Dr3", "Dr7", "EFlags",
}


def decode_pointer(encoded: int, cookie: int, bits: int = 64) -> int:
    """RtlDecodePointer: rotate left by (cookie & (bits-1)), then XOR with the cookie."""
    mask = (1 << bits) - 1
    n = cookie & (bits - 1)
    encoded &= mask
    if n:
        encoded = ((encoded << n) | (encoded >> (bits - n))) & mask
    return encoded ^ (cookie & 0xFFFFFFFF)


_GPRS = {
    "rax": ("eax", "ax", "al", "ah"),
    "rbx": ("ebx", "bx", "bl", "bh"),
    "rcx": ("ecx", "cx", "cl", "ch"),
    "rdx": ("edx", "dx", "dl", "dh"),
    "rsi": ("esi", "si", "sil"),
    "rdi": ("edi", "di", "dil"),
    "rbp": ("ebp", "bp", "bpl"),
    "rsp": ("esp", "sp", "spl"),
}
_GPRS.update({f"r{i}": (f"r{i}d", f"r{i}w", f"r{i}b") for i in range(8, 16)})
_CANON64 = {sub: full for full, subs in _GPRS.items() for sub in (full,) + subs}
_CANON32 = {sub: subs[0] for full, subs in _GPRS.items() if not full[1:].isdigit() for sub in subs}


# capstone 5.0.7 marks the destination of `movups [rcx+0x70], xmm0` as READ.
# A memory operands[0] of these mnemonics is a write.
_RMW = {
    "add", "sub", "and", "or", "xor", "inc", "dec", "neg", "not", "adc", "sbb",
    "shl", "shr", "sar", "sal", "rol", "ror", "rcl", "rcr", "bts", "btr", "btc",
    "xchg", "xadd", "cmpxchg", "pop",
}


def _is_store(mnemonic: str) -> bool:
    m = mnemonic[1:] if mnemonic.startswith("v") else mnemonic
    return m.startswith(("mov", "stos", "set")) or m in _RMW


class HandlerAnalysis(NamedTuple):
    tracked: Set[str]  # CONTEXT fields written through a pointer derived from ContextRecord
    paper_baseline: Set[str]  # exact-displacement match on the paper's register set
    continue_execution: bool  # loads -1 into the return register somewhere
    instructions: int
    notes: List[str]


def analyze_handler(code: bytes, address: int, is64: bool, max_insns: int = 400) -> HandlerAnalysis:
    """Linear sweep that tracks EXCEPTION_POINTERS and ContextRecord through registers
    and stack slots. Does not follow calls or jumps and does not merge paths."""
    if not HAS_CAPSTONE:
        raise RuntimeError("capstone is not installed")

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is64 else capstone.CS_MODE_32)
    md.detail = True
    bits = 64 if is64 else 32
    ptr = bits // 8
    canon_map = _CANON64 if is64 else _CANON32
    sp_name, bp_name = ("rsp", "rbp") if is64 else ("esp", "ebp")
    ret_reg = "rax" if is64 else "eax"
    volatile = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"} if is64 else {"eax", "ecx", "edx"}

    regs: Dict[str, str] = {}  # canonical register -> "ep" | "ctx" | "rec"
    slots: Dict[int, str] = {}  # stack offset relative to SP at entry -> tag
    sp: Optional[int] = 0
    frame: Optional[int] = None
    if is64:
        regs["rcx"] = "ep"  # first argument
    else:
        slots[4] = "ep"  # [esp+4] at entry (stdcall)

    tracked: Set[str] = set()
    paper: Set[str] = set()
    notes: List[str] = []
    continue_execution = False
    end = address + len(code)
    max_target = address
    count = 0

    def canon(reg_id: int) -> Optional[str]:
        if not reg_id:
            return None
        name = ins.reg_name(reg_id)
        return canon_map.get(name, name)

    def mem_slot(op) -> Optional[int]:
        if op.mem.index:
            return None
        base = canon(op.mem.base)
        if base == sp_name and sp is not None:
            return sp + op.mem.disp
        if base == bp_name and frame is not None:
            return frame + op.mem.disp
        return None

    def mem_tag(op) -> Optional[str]:
        slot = mem_slot(op)
        if slot is not None:
            return slots.get(slot)
        base = canon(op.mem.base)
        if base and not op.mem.index and regs.get(base) == "ep":
            if op.mem.disp == ptr:
                return "ctx"
            if op.mem.disp == 0:
                return "rec"
        return None

    def set_reg(name: Optional[str], tag: Optional[str]) -> None:
        if not name or name == sp_name:
            return
        if tag:
            regs[name] = tag
        else:
            regs.pop(name, None)

    for ins in md.disasm(code, address):
        count += 1
        if count > max_insns:
            notes.append("truncated")
            break
        mnem = ins.mnemonic.split()[-1]  # drop lock/rep prefixes
        ops = ins.operands

        # memory writes into CONTEXT
        for position, op in enumerate(ops):
            if op.type != cs_x86.X86_OP_MEM:
                continue
            if not (op.access & capstone.CS_AC_WRITE) and not (position == 0 and _is_store(mnem)):
                continue
            base = canon(op.mem.base)
            lo, hi = op.mem.disp, op.mem.disp + op.size
            if base and not op.mem.index and regs.get(base) == "ctx":
                for off, size, name in CONTEXT_FIELDS[bits]:
                    if off < hi and lo < off + size:
                        tracked.add(name)
            if base and not op.mem.index and base not in (sp_name, bp_name, "rip"):
                if lo in PAPER_FIELDS[bits]:
                    paper.add(PAPER_FIELDS[bits][lo])

        # data flow
        handled = False
        if mnem == "mov" and len(ops) == 2:
            dst, src = ops
            handled = True
            if dst.type == cs_x86.X86_OP_REG:
                dname = canon(dst.reg)
                if src.type == cs_x86.X86_OP_REG:
                    sname = canon(src.reg)
                    if dname == bp_name and sname == sp_name:
                        frame = sp
                    set_reg(dname, regs.get(sname))
                elif src.type == cs_x86.X86_OP_MEM:
                    set_reg(dname, mem_tag(src))
                else:
                    set_reg(dname, None)
                    if dname == ret_reg and (src.imm & 0xFFFFFFFF) == 0xFFFFFFFF:
                        continue_execution = True
            elif dst.type == cs_x86.X86_OP_MEM:
                slot = mem_slot(dst)
                if slot is not None:
                    tag = regs.get(canon(src.reg)) if src.type == cs_x86.X86_OP_REG else None
                    if tag:
                        slots[slot] = tag
                    else:
                        slots.pop(slot, None)
        elif mnem == "xchg" and len(ops) == 2 and all(o.type == cs_x86.X86_OP_REG for o in ops):
            a, b = canon(ops[0].reg), canon(ops[1].reg)
            ta, tb = regs.get(a), regs.get(b)
            set_reg(a, tb)
            set_reg(b, ta)
            handled = True
        elif mnem == "push" and ops:
            handled = True
            if sp is not None:
                sp -= ptr
                op = ops[0]
                if op.type == cs_x86.X86_OP_REG:
                    tag = regs.get(canon(op.reg))
                elif op.type == cs_x86.X86_OP_MEM:
                    tag = mem_tag(op)
                else:
                    tag = None
                if tag:
                    slots[sp] = tag
                else:
                    slots.pop(sp, None)
        elif mnem == "pop" and ops:
            handled = True
            op = ops[0]
            if op.type == cs_x86.X86_OP_REG:
                name = canon(op.reg)
                set_reg(name, slots.get(sp) if sp is not None else None)
                if name == bp_name:
                    frame = None
            if sp is not None:
                sp += ptr
        elif mnem in ("sub", "add", "and") and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and canon(ops[0].reg) == sp_name:
            handled = True
            if mnem == "and" or ops[1].type != cs_x86.X86_OP_IMM or sp is None:
                sp = None  # stack alignment or variable adjustment: stop tracking slots
            else:
                sp += -ops[1].imm if mnem == "sub" else ops[1].imm
        elif mnem == "lea" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG:
            handled = True
            dname = canon(ops[0].reg)
            src_base = canon(ops[1].mem.base)
            if dname == bp_name and src_base == sp_name and sp is not None and not ops[1].mem.index:
                frame = sp + ops[1].mem.disp
            elif dname == sp_name:
                sp = frame + ops[1].mem.disp if (src_base == bp_name and frame is not None) else None
            set_reg(dname, None)
        elif mnem == "or" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG:
            if canon(ops[0].reg) == ret_reg and ops[1].type == cs_x86.X86_OP_IMM and (ops[1].imm & 0xFFFFFFFF) == 0xFFFFFFFF:
                continue_execution = True
        elif mnem == "call":
            handled = True
            for reg in volatile:
                regs.pop(reg, None)

        if not handled:
            _, written = ins.regs_access()
            for reg_id in written:
                name = canon(reg_id)
                if name and name != sp_name:
                    regs.pop(name, None)

        # stop at the end of the function
        is_jump = capstone.CS_GRP_JUMP in ins.groups
        if is_jump and ops and ops[0].type == cs_x86.X86_OP_IMM and address <= ops[0].imm < end:
            max_target = max(max_target, ops[0].imm)
        if mnem == "int3":
            break
        if (mnem.startswith("ret") or mnem == "jmp") and ins.address >= max_target:
            break

    return HandlerAnalysis(tracked, paper, continue_execution, count, notes)


class VadRange(NamedTuple):
    start: int
    end: int  # inclusive
    path: Optional[str]
    private: bool
    protection: str


class ExceptionHooks(interfaces.plugins.PluginInterface):
    """Lists VEH/VCH handlers, exception filters, dispatcher hooks and instrumentation
    callbacks per process."""

    _required_framework_version = (2, 6, 0)
    _version = (0, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="threads", component=threads.Threads, version=(3, 0, 0)),
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
            requirements.VersionRequirement(name="pdbutil", component=pdbutil.PDBUtility, version=(1, 0, 0)),
            requirements.VersionRequirement(name="pe_symbols", component=pe_symbols.PESymbols, version=(3, 0, 0)),
            requirements.ListRequirement(
                name="pid", element_type=int, optional=True,
                description="Process IDs to include (all other processes are excluded)",
            ),
            requirements.BooleanRequirement(
                name="all", default=False, optional=True,
                description="Also list processes that have no exception hooks",
            ),
            requirements.BooleanRequirement(
                name="analyze", default=False, optional=True,
                description="Statically analyze every handler (requires capstone)",
            ),
            requirements.BooleanRequirement(
                name="debug_registers", default=False, optional=True,
                description="Also report armed hardware breakpoints of each thread",
            ),
            requirements.BooleanRequirement(
                name="no_consensus", default=False, optional=True,
                description="Skip comparing image-backed handler bytes with other processes",
            ),
            requirements.IntRequirement(
                name="native_rva", optional=True,
                description="RVA of LdrpVectorHandlerList in the 64-bit ntdll (skips the PDB lookup)",
            ),
            requirements.IntRequirement(
                name="wow64_rva", optional=True,
                description="RVA of LdrpVectorHandlerList in the 32-bit (SysWOW64) ntdll",
            ),
            requirements.IntRequirement(
                name="native_ueh_rva", optional=True,
                description="RVA of BasepCurrentTopLevelFilter in the 64-bit kernelbase (skips the PDB lookup)",
            ),
            requirements.IntRequirement(
                name="wow64_ueh_rva", optional=True,
                description="RVA of BasepCurrentTopLevelFilter in the 32-bit (SysWOW64) kernelbase",
            ),
        ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._rva_cache: Dict[Tuple[str, str], Optional[int]] = {}
        self._pdb_tables: Dict[str, str] = {}
        self._pdb_failures: Dict[str, int] = {}
        self._export_cache: Dict[Tuple[str, str], int] = {}
        self._proc_modules = None
        self._layer_pids: Dict[str, int] = {}
        self._symbol_vads: Dict[int, pe_symbols.ranges_type] = {}

    def _read(self, layer_name: str, address: int, size: int) -> Optional[bytes]:
        try:
            return self.context.layers[layer_name].read(address, size)
        except exceptions.InvalidAddressException:
            return None

    def _read_ptr(self, layer_name: str, address: int, ptr: int) -> Optional[int]:
        data = self._read(layer_name, address, ptr)
        return int.from_bytes(data, "little") if data else None

    def _read_code(self, layer_name: str, address: int, size: int) -> bytes:
        """Read up to `size` bytes, stopping at the first unreadable page instead of padding."""
        layer = self.context.layers[layer_name]
        out = b""
        cur = address
        while len(out) < size:
            chunk = min(size - len(out), 0x1000 - (cur & 0xFFF))
            try:
                out += layer.read(cur, chunk)
            except exceptions.InvalidAddressException:
                break
            cur += chunk
        return out

    def _read_int(self, layer_name: str, address: int, size: int) -> Optional[int]:
        data = self._read(layer_name, address, size)
        return int.from_bytes(data, "little") if data else None

    def _read_cstr(self, layer_name: str, address: int, limit: int = 256) -> Optional[bytes]:
        data = self._read_code(layer_name, address, limit)
        end = data.find(b"\0")
        return data[:end] if end != -1 else None

    def _export_rva(self, layer_name: str, base: int, wanted: str) -> Optional[int]:
        """RVA of an export, parsed from the in-memory export directory."""
        e_lfanew = self._read_int(layer_name, base + 0x3C, 4)
        if e_lfanew is None:
            return None
        nt = base + e_lfanew
        magic = self._read_int(layer_name, nt + 0x18, 2)
        if magic not in (0x10B, 0x20B):
            return None
        directory = nt + 0x18 + (0x60 if magic == 0x10B else 0x70)
        exp_rva = self._read_int(layer_name, directory, 4)
        exp_size = self._read_int(layer_name, directory + 4, 4)
        if not exp_rva or exp_size is None:
            return None
        ed = base + exp_rva
        fields = [self._read_int(layer_name, ed + off, 4) for off in (0x18, 0x1C, 0x20, 0x24)]
        if None in fields:
            return None
        count, functions, names, ordinals = fields
        target = wanted.encode()
        lo, hi = 0, count - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            name_rva = self._read_int(layer_name, base + names + 4 * mid, 4)
            name = self._read_cstr(layer_name, base + name_rva) if name_rva is not None else None
            if name is None:
                return None
            if name == target:
                ordinal = self._read_int(layer_name, base + ordinals + 2 * mid, 2)
                if ordinal is None:
                    return None
                rva = self._read_int(layer_name, base + functions + 4 * ordinal, 4)
                if rva is None or exp_rva <= rva < exp_rva + exp_size:  # forwarder string
                    return None
                return rva
            if name < target:
                lo = mid + 1
            else:
                hi = mid - 1
        return None

    @staticmethod
    def _vad_ranges(proc, protect_values) -> List[VadRange]:
        ranges = []
        try:
            for vad in proc.get_vad_root().traverse():
                try:
                    path = vad.get_file_name()
                    ranges.append(
                        VadRange(
                            vad.get_start(),
                            vad.get_end(),
                            path if isinstance(path, str) else None,
                            bool(vad.get_private_memory()),
                            vad.get_protection(protect_values, vadinfo.winnt_protections),
                        )
                    )
                except exceptions.InvalidAddressException:
                    continue
        except exceptions.InvalidAddressException:
            pass
        return ranges

    @staticmethod
    def _vad_for(vads: List[VadRange], address: int) -> Tuple[Optional[VadRange], str]:
        for vad in vads:
            if vad.start <= address <= vad.end:
                if vad.path:
                    kind = "image" if vad.path.lower().endswith(IMAGE_EXTS) else "mapped"
                elif vad.private:
                    kind = "private"
                else:
                    kind = "shared"
                return vad, kind
        return None, "unmapped"

    def _process_modules(self):
        """pe_symbols' module map, and the PID of each process layer.

        One process can have several layer names, so peers are compared by PID.
        """
        if self._proc_modules is None:
            modules: Dict[str, List[Tuple[str, int, int]]] = {}
            for proc, layer_name, vads in pe_symbols.PESymbols.get_all_vads_with_file_paths(
                self.context, self.config["kernel"]
            ):
                self._layer_pids[layer_name] = int(proc.UniqueProcessId)
                for start, size, path in vads:
                    filename = pe_symbols.PESymbols.filename_for_path(path)
                    modules.setdefault(filename, []).append((layer_name, start, size))
            self._proc_modules = modules
        return self._proc_modules

    def _owner(self, proc, vad: Optional[VadRange], address: int) -> str:
        if not vad or not vad.path:
            return "<unbacked>"
        base = ntpath.basename(vad.path)
        symbol = None
        try:
            vads = pe_symbols.PESymbols.get_vads_for_process_cache(self._symbol_vads, proc)
            if vads:
                _, symbol = pe_symbols.PESymbols.path_and_symbol_for_address(
                    self.context, self.config_path, self._process_modules(), vads, address
                )
        except Exception as excp:  # noqa: BLE001
            # pe_symbols raises ValueError on C++ symbols that contain '!'
            vollog.debug(f"symbol lookup failed at {address:#x}: {type(excp).__name__}: {excp}")
        return f"{base}!{symbol}" if symbol else f"{base}+{address - vad.start:#x}"

    def _consensus(self, pid: int, layer_name: str, vad: Optional[VadRange], address: int) -> str:
        """Compare the bytes at `address` with the same image in other processes."""
        if self.config.get("no_consensus") or not vad or not vad.path:
            return "n/a"
        mine = self._read(layer_name, address, CONSENSUS_BYTES)
        if mine is None:
            return "unreadable"
        name = ntpath.basename(vad.path).lower()
        same = differ = 0
        for peer_layer, start, _size in self._process_modules().get(name, []):
            if start != vad.start or peer_layer == layer_name or self._layer_pids.get(peer_layer) == pid:
                continue
            theirs = self._read(peer_layer, address, CONSENSUS_BYTES)
            if theirs is None:
                continue
            if theirs == mine:
                same += 1
            else:
                differ += 1
            if same + differ >= MAX_PEERS:
                break
        if same + differ == 0:
            return "no peers"
        if differ and not same:
            return f"DIFFERS ({differ} peers)"
        if differ:
            return f"mixed ({same} same, {differ} differ)"
        return f"matches {same} peers"

    def _pdb_table(self, layer_name: str, pdb_name: str, base: int, size: int) -> Optional[str]:
        """Symbol table for a PDB, loaded once.

        If the RSDS record is paged out in this process, try other processes that map the
        same image at the same base.
        """
        if pdb_name in self._pdb_tables:
            return self._pdb_tables[pdb_name]
        if self._pdb_failures.get(pdb_name, 0) >= MAX_PDB_TRIES:
            return None
        candidates = [layer_name] + [
            peer
            for entries in self._process_modules().values()
            for peer, start, peer_size in entries
            if start == base and peer_size == size and peer != layer_name
        ]
        for candidate in candidates:
            if self._pdb_failures.get(pdb_name, 0) >= MAX_PDB_TRIES:
                break
            try:
                table = pdbutil.PDBUtility.symbol_table_from_pdb(
                    self.context,
                    interfaces.configuration.path_join(self.config_path, pdb_name[:-4]),
                    candidate,
                    pdb_name,
                    base,
                    size,
                )
                self._pdb_tables[pdb_name] = table
                return table
            except exceptions.VolatilityException as excp:
                # RSDS page not resident, or no PDB available offline
                self._pdb_failures[pdb_name] = self._pdb_failures.get(pdb_name, 0) + 1
                vollog.debug(f"{pdb_name} symbols unavailable via layer {candidate}: {excp}")
        return None

    def _symbol_rva(self, layer_name: str, pdb_name: str, base: int, size: int, symbol: str) -> Optional[int]:
        key = (pdb_name, symbol)
        if key in self._rva_cache:
            return self._rva_cache[key]
        table = self._pdb_table(layer_name, pdb_name, base, size)
        if table is None:
            return None
        module = self.context.module(table, layer_name=layer_name, offset=base)
        for name in (symbol, "_" + symbol):
            try:
                rva = module.get_absolute_symbol_address(name) - base
                vollog.info(f"{pdb_name}: {symbol} at RVA {rva:#x}")
                self._rva_cache[key] = rva
                return rva
            except exceptions.SymbolError:
                continue
        self._rva_cache[key] = None  # PDB loaded, symbol absent
        return None

    def _cached_export(self, layer_name: str, module_key: str, base: int, name: str) -> Optional[int]:
        key = (module_key, name)
        if key not in self._export_cache:
            rva = self._export_rva(layer_name, base, name)
            if rva is None:
                return None  # export directory paged out in this process
            self._export_cache[key] = rva
        return self._export_cache[key]

    def _dispatcher_checks(self, proc, pid, name, layer_name, vads, label, bits, ntdll, is_wow64):
        """Inline patch on KiUserExceptionDispatcher, and on x64 the pointer it calls first."""
        rows, alerts = [], []
        na = renderers.NotApplicableValue()
        rva = self._cached_export(layer_name, f"ntdll_{label}", ntdll.start, DISPATCHER)
        if rva is None:
            return rows, alerts, f"{label}: {DISPATCHER} export unreadable"
        address = ntdll.start + rva
        owner = f"ntdll.dll!{DISPATCHER}"

        # inline patch
        consensus = self._consensus(pid, layer_name, ntdll, address)
        if consensus.startswith(("DIFFERS", "mixed")):
            first = self._read(layer_name, address, 2) or b""
            findings = ["first bytes differ from the same ntdll in other processes (inline hook?)"]
            if first[:1] in (b"\xe9", b"\xeb") or first == b"\xff\x25":
                findings.append("starts with a jump")
            rows.append((1, (pid, name, "HOOK", label, na, na, format_hints.Hex(address), "image",
                             na, owner, consensus, "; ".join(findings))))
            alerts.append(f"{label} {DISPATCHER} patched? ({consensus})")

        # x64: `mov rax, [rip+disp32]` loads ntdll!Wow64PrepareForException, NULL in native processes
        if bits == 64:
            code = self._read(layer_name, address, 16) or b""
            index = code.find(b"\x48\x8b\x05")
            if 0 <= index <= 8:
                disp = int.from_bytes(code[index + 3:index + 7], "little", signed=True)
                slot = address + index + 7 + disp
                value = self._read_int(layer_name, slot, 8)
                if value:
                    vad, memory = self._vad_for(vads, value)
                    target_owner = self._owner(proc, vad, value)
                    findings = [f"{DISPATCHER} calls this pointer before any handler"]
                    expected = is_wow64 and memory == "image" and target_owner.lower().startswith("wow64")
                    if not expected:
                        findings.append("UNEXPECTED: only WoW64 processes set it, to code in wow64*.dll")
                        alerts.append(f"{label} dispatcher pointer set to {target_owner}")
                    rows.append((1, (pid, name, "DISPPTR", label, na, format_hints.Hex(slot),
                                     format_hints.Hex(value), memory, vad.protection if vad else na,
                                     target_owner, "n/a", "; ".join(findings))))
        return rows, alerts, None

    def _walk(self, layer_name: str, head: int, bits: int, cookie: Optional[int]):
        layout = LAYOUTS[bits]
        ptr = layout["ptr"]
        entries: List[Tuple[int, int, Optional[int]]] = []
        problems: List[str] = []
        flink = self._read_ptr(layer_name, head, ptr)
        if flink is None:
            return entries, ["list head unreadable"]
        if flink == head:
            return entries, problems
        if self._read_ptr(layer_name, flink + ptr, ptr) != head:
            problems.append("head.Flink.Blink != head (wrong RVA/layout, or a tampered list)")
        seen = set()
        cur = flink
        while cur != head and len(entries) < MAX_ENTRIES:
            if cur in seen:
                problems.append("loop in list")
                break
            seen.add(cur)
            encoded = self._read_ptr(layer_name, cur + layout["handler"], ptr)
            if encoded is None:
                problems.append(f"entry {cur:#x} unreadable (paged out?)")
                break
            decoded = decode_pointer(encoded, cookie, bits) if cookie else None
            entries.append((cur, encoded, decoded))
            nxt = self._read_ptr(layer_name, cur, ptr)
            if nxt is None:
                problems.append(f"entry {cur:#x}: Flink unreadable")
                break
            cur = nxt
        return entries, problems

    def _peb_flags(self, proc, layer_name: str, bits: int) -> Optional[int]:
        try:
            if bits == 64:
                peb = int(proc.Peb)
            else:
                peb32 = proc.get_peb32()
                if peb32 is None:
                    return None
                peb = peb32.vol.offset
        except (AttributeError, exceptions.InvalidAddressException):
            return None
        data = self._read(layer_name, peb + LAYOUTS[bits]["peb_flags"], 4)
        return int.from_bytes(data, "little") if data else None

    @staticmethod
    def _instrumentation_callback(proc) -> Optional[int]:
        for obj in (proc.Pcb, proc):
            try:
                if obj.has_member("InstrumentationCallback"):
                    return int(obj.InstrumentationCallback)
            except exceptions.InvalidAddressException:
                return None
        return None

    def _armed_breakpoints(self, proc) -> Generator[Tuple[int, int, int, int, int], None, None]:
        """(tid, dr_index, address, rw, len) for every enabled Dr0-3."""
        for thread in threads.Threads.list_threads(self.context, self.config["kernel"], proc):
            try:
                if thread.Tcb.State == 4:  # terminated
                    continue
                trap = thread.Tcb.TrapFrame
                if not trap:
                    continue
                dr7 = int(trap.Dr7)
                if not dr7 & 0xFF:
                    continue
                tid = int(thread.Cid.UniqueThread)
                for i in range(4):
                    if dr7 & (0b11 << (2 * i)):
                        address = int(getattr(trap, f"Dr{i}"))
                        rw = (dr7 >> (16 + 4 * i)) & 0b11
                        length = (dr7 >> (18 + 4 * i)) & 0b11
                        yield tid, i, address, rw, length
            except (AttributeError, exceptions.InvalidAddressException):
                continue

    def _process(self, proc, protect_values):
        pid = int(proc.UniqueProcessId)
        name = proc.ImageFileName.cast("string", max_length=proc.ImageFileName.vol.count, errors="replace")
        try:
            layer_name = proc.add_process_layer()
        except exceptions.InvalidAddressException:
            return

        vads = self._vad_ranges(proc, protect_values)
        if not vads:
            return
        cookie = int(proc.Cookie) if proc.has_member("Cookie") else None
        is_wow64 = proc.get_is_wow64()
        arch = "wow64" if is_wow64 else "x64"
        na = renderers.NotApplicableValue()
        children = []
        summary: List[str] = [f"cookie={cookie:#010x}" if cookie is not None else "cookie=?"]
        alerts: List[str] = []
        handler_count = 0
        incomplete = False  # a read failed: show the process even without alerts

        # (label, bits, ntdll pdb, ntdll path, VEH rva option, kernelbase pdb, kernelbase path, UEH rva option)
        # PDB names are case-sensitive, as in the RSDS records on 26200
        flavours = [("native", 64, "ntdll.pdb", "\\system32\\ntdll.dll", "native_rva",
                     "kernelbase.pdb", "\\system32\\kernelbase.dll", "native_ueh_rva")]
        if is_wow64:
            flavours.append(("wow64", 32, "wntdll.pdb", "\\syswow64\\ntdll.dll", "wow64_rva",
                             "wkernelbase.pdb", "\\syswow64\\kernelbase.dll", "wow64_ueh_rva"))

        for label, bits, pdb_name, suffix, rva_option, kb_pdb, kb_suffix, ueh_option in flavours:
            ntdll = next((v for v in vads if v.path and v.path.lower().endswith(suffix)), None)
            if not ntdll:
                summary.append(f"{label}: ntdll not mapped")
                continue

            # dispatcher checks need no symbols
            rows, hook_alerts, note = self._dispatcher_checks(
                proc, pid, name, layer_name, vads, label, bits, ntdll, is_wow64
            )
            children.extend(rows)
            alerts.extend(hook_alerts)
            if note:
                summary.append(note)

            # VEH / VCH lists
            rva = self.config.get(rva_option)
            if rva is None:
                rva = self._symbol_rva(layer_name, pdb_name, ntdll.start, ntdll.end - ntdll.start + 1, LIST_SYMBOL)
            if rva is None:
                incomplete = True
                summary.append(f"{label}: no {LIST_SYMBOL} (offline? pass --{rva_option.replace('_', '-')})")
            else:
                flags = self._peb_flags(proc, layer_name, bits)
                counts = {}
                for kind in ("VEH", "VCH"):
                    head = ntdll.start + rva + LAYOUTS[bits][kind]
                    entries, problems = self._walk(layer_name, head, bits, cookie)
                    if problems == ["list head unreadable"]:
                        # paged out: unknown, not zero
                        counts[kind] = None
                        incomplete = True
                        summary.append(f"{label}: {kind} list unreadable (paged out?)")
                        continue
                    counts[kind] = len(entries)
                    for problem in problems:
                        alerts.append(f"{label} {kind}: {problem}")
                    for index, (entry, encoded, decoded) in enumerate(entries):
                        handler_count += 1
                        children.append(
                            self._handler_row(proc, pid, name, layer_name, vads, kind, label, bits, index, entry, decoded)
                        )

                if flags is not None:
                    for kind, bit in (("VEH", PROCESS_USING_VEH), ("VCH", PROCESS_USING_VCH)):
                        if counts.get(kind) is None:
                            continue
                        flag = bool(flags & bit)
                        if flag != bool(counts[kind]):
                            alerts.append(
                                f"{label} PEB ProcessUsing{kind}={int(flag)} but {counts[kind]} {kind} entries"
                            )
                shown = {k: "?" if counts.get(k) is None else counts[k] for k in ("VEH", "VCH")}
                line = f"{label}: VEH={shown['VEH']} VCH={shown['VCH']}"
                if flags is not None:
                    line += f" PEB.CrossProcessFlags={flags:#x}"
                summary.append(line)

            # unhandled exception filter
            kernelbase = next((v for v in vads if v.path and v.path.lower().endswith(kb_suffix)), None)
            if not kernelbase:
                continue
            ueh_rva = self.config.get(ueh_option)
            if ueh_rva is None:
                ueh_rva = self._symbol_rva(
                    layer_name, kb_pdb, kernelbase.start, kernelbase.end - kernelbase.start + 1, UEH_SYMBOL
                )
            if ueh_rva is None:
                summary.append(f"{label}: no {UEH_SYMBOL} (offline? pass --{ueh_option.replace('_', '-')})")
                continue
            slot = kernelbase.start + ueh_rva
            encoded = self._read_int(layer_name, slot, bits // 8)
            if encoded is None:
                incomplete = True
                summary.append(f"{label}: UEH unreadable (paged out?)")
                continue
            decoded = decode_pointer(encoded, cookie, bits) if (encoded and cookie) else None
            if encoded and (decoded is None or decoded):  # 0 = never set; decodes to 0 = set to NULL
                handler_count += 1
                children.append(
                    self._handler_row(proc, pid, name, layer_name, vads, "UEH", label, bits, 0, slot, decoded)
                )
                summary.append(f"{label}: UEH set")

        callback = self._instrumentation_callback(proc)
        if callback:
            vad, memory = self._vad_for(vads, callback)
            findings = ["instrumentation callback set"]
            if memory not in ("image",):
                findings.append("UNBACKED")
            children.append(
                (1, (pid, name, "IC", arch, na, na, format_hints.Hex(callback), memory,
                     vad.protection if vad else na, self._owner(proc, vad, callback),
                     self._consensus(pid, layer_name, vad, callback), "; ".join(findings)))
            )

        hwbp = 0
        if self.config.get("debug_registers"):
            rw_names = {0: "exec", 1: "write", 2: "io", 3: "rw"}
            for tid, index, address, rw, length in self._armed_breakpoints(proc):
                hwbp += 1
                vad, memory = self._vad_for(vads, address)
                children.append(
                    (1, (pid, name, "HWBP", arch, index, na, format_hints.Hex(address), memory,
                         vad.protection if vad else na, self._owner(proc, vad, address), "n/a",
                         f"TID {tid}: Dr{index} {rw_names[rw]} len={length + 1 if length != 2 else 8}"))
                )
        if hwbp and handler_count:
            alerts.append(f"{hwbp} armed hardware breakpoint(s) AND exception handlers: patchless-hook pattern")

        if not children and not alerts and not incomplete and not self.config.get("all"):
            return

        yield (0, (pid, name, "PROCESS", arch, na, na, na, na, na, na, na,
                   "; ".join(summary + [f"!! {a}" for a in alerts])))
        yield from children

    def _handler_row(self, proc, pid, name, layer_name, vads, kind, label, bits, index, entry, decoded):
        na = renderers.NotApplicableValue()
        findings: List[str] = []
        if decoded is None:
            return (1, (pid, name, kind, label, index, format_hints.Hex(entry), na, "?", na, na, na,
                        "cannot decode: process cookie unknown"))

        vad, memory = self._vad_for(vads, decoded)
        if memory == "unmapped":
            findings.append("decoded pointer is in no VAD (wrong cookie, corrupt or freed entry)")
        elif memory in ("private", "shared"):
            findings.append("UNBACKED handler")
        # image VADs always show PAGE_EXECUTE_WRITECOPY
        if vad and memory != "image" and "WRITE" in vad.protection and "EXECUTE" in vad.protection:
            findings.append("handler page is writable+executable")

        # "mixed": the same stomp in several processes makes some peers agree
        consensus = self._consensus(pid, layer_name, vad, decoded)
        if consensus.startswith(("DIFFERS", "mixed")):
            findings.append("handler bytes differ from the same image in other processes (stomped?)")

        if self.config.get("analyze") and HAS_CAPSTONE and memory != "unmapped":
            code = self._read_code(layer_name, decoded, CODE_BYTES)
            if code:
                result = analyze_handler(code, decoded, bits == 64)
                hits = sorted(result.tracked & INTERESTING)
                if hits:
                    findings.append("writes CONTEXT." + ",".join(hits))
                if result.paper_baseline:
                    findings.append("paper_baseline=" + ",".join(sorted(result.paper_baseline)))
                if result.continue_execution:
                    findings.append("can return CONTINUE_EXECUTION")
            else:
                findings.append("handler code unreadable")

        return (1, (pid, name, kind, label, index, format_hints.Hex(entry), format_hints.Hex(decoded),
                    memory, vad.protection if vad else na, self._owner(proc, vad, decoded), consensus,
                    "; ".join(findings)))

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        if self.config.get("analyze") and not HAS_CAPSTONE:
            vollog.warning("--analyze needs capstone (pip install capstone); skipping analysis")
        protect_values = vadinfo.VadInfo.protect_values(self.context, kernel.layer_name, kernel.symbol_table_name)
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        for proc in pslist.PsList.list_processes(
            context=self.context, kernel_module_name=self.config["kernel"], filter_func=filter_func
        ):
            try:
                yield from self._process(proc, protect_values)
            except exceptions.InvalidAddressException as excp:
                vollog.debug(f"PID {proc.UniqueProcessId}: {excp}")
            except Exception as excp:  # noqa: BLE001
                yield self._error_row(proc, excp)

    @staticmethod
    def _error_row(proc, excp: Exception):
        """Row for a process that raised an error."""
        na = renderers.NotApplicableValue()
        try:
            pid = int(proc.UniqueProcessId)
            name = proc.ImageFileName.cast("string", max_length=proc.ImageFileName.vol.count, errors="replace")
        except Exception:  # noqa: BLE001
            pid, name = -1, "?"
        vollog.warning(f"PID {pid}: {type(excp).__name__}: {excp}")
        return (0, (pid, name, "PROCESS", "?", na, na, na, na, na, na, na,
                    f"!! not fully examined, plugin error: {type(excp).__name__}: {excp}"))

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("Kind", str),
                ("List", str),
                ("Index", int),
                ("Entry", format_hints.Hex),
                ("Address", format_hints.Hex),
                ("Memory", str),
                ("Protection", str),
                ("Owner", str),
                ("Consensus", str),
                ("Findings", str),
            ],
            self._generator(),
        )
