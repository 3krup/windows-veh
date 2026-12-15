"""Offline tests for windows.exceptionhooks.

Run from the repo root (needs volatility3 and capstone installed):
    python -m unittest discover -s tests -v

The x64 fixture was produced by harness/veh-testcases on Windows 11 26200.9974:
    veh-testcases.exe image,vch,ctxwrite > tests/fixtures/harness_x64_26200.9974.jsonl
    veh-testcases.exe vch-remove >> tests/fixtures/harness_x64_26200.9974.jsonl
"""

import importlib.util
import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"

spec = importlib.util.spec_from_file_location(
    "exceptionhooks", ROOT / "plugins" / "windows" / "exceptionhooks.py"
)
eh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(eh)


def load(name):
    return [json.loads(line) for line in (FIXTURES / name).read_text().splitlines() if line.strip()]


X64 = load("harness_x64_26200.9974.jsonl")
PROC = next(r for r in X64 if r["type"] == "process")
ENTRIES = [r for r in X64 if r["type"] == "entry"]


class DecodeAgainstLiveGroundTruth(unittest.TestCase):
    def test_formula_matches_every_live_entry(self):
        cookie = int(PROC["cookie"], 16)
        self.assertTrue(ENTRIES)
        for e in ENTRIES:
            self.assertEqual(
                eh.decode_pointer(int(e["encoded"], 16), cookie, 64), int(e["decoded"], 16), e
            )
            self.assertTrue(e["formula_matches_api"], "harness: formula != DecodePointer")

    def test_32bit_round_trip(self):
        # decode inverts RtlEncodePointer's x86 form
        cookie, ptr = 0x9DD232A6, 0x00401000
        n = cookie & 0x1F
        x = (ptr ^ cookie) & 0xFFFFFFFF
        encoded = ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF
        self.assertEqual(eh.decode_pointer(encoded, cookie, 32), ptr)


class LayoutMatchesLiveGroundTruth(unittest.TestCase):
    def test_entry_handler_offset(self):
        offsets = {r["found_at_offset"] for r in X64 if r["type"] == "layout"}
        self.assertEqual(offsets, {hex(eh.LAYOUTS[64]["handler"])})

    def test_list_heads_relative_to_symbol(self):
        heads = {r["kind"]: int(r["head_rva"], 16) for r in X64 if r["type"] == "list"}
        base = heads["VEH"] - eh.LAYOUTS[64]["VEH"]
        self.assertEqual(heads["VCH"] - base, eh.LAYOUTS[64]["VCH"])

    def test_peb_flag_follows_list(self):
        flag = next(r for r in X64 if r["type"] == "flag_test")
        self.assertEqual((flag["before"], flag["during"], flag["after_remove"]), (False, True, False))


@unittest.skipUnless(eh.HAS_CAPSTONE, "capstone not installed")
class AnalyzerOnRealCompilerOutput(unittest.TestCase):
    def analyze(self, entry):
        return eh.analyze_handler(bytes.fromhex(entry["code"]), int(entry["decoded"], 16), True)

    def test_ctxwrite_handler(self):
        entry = next(e for e in ENTRIES if e["ours"] == "ctxwrite")
        r = self.analyze(entry)
        # rustc merged "Rax = 0; Dr7 = 0" into one 16-byte movups at CONTEXT+0x70
        self.assertEqual(r.tracked, {"Rip", "Rax", "Dr7"})
        self.assertEqual(r.paper_baseline, {"Rip"})  # exact displacement misses Rax
        self.assertTrue(r.continue_execution)

    def test_rust_std_stack_overflow_handler_is_quiet(self):
        entry = next(e for e in ENTRIES if e["ours"] is None and e["kind"] == "VEH")
        r = self.analyze(entry)
        self.assertEqual(r.tracked, set())
        self.assertEqual(r.paper_baseline, set())
        self.assertFalse(r.continue_execution)

    def test_counter_handlers_are_quiet(self):
        for label in ("image", "vch"):
            entry = next(e for e in ENTRIES if e["ours"] == label)
            r = self.analyze(entry)
            self.assertEqual((r.tracked, r.paper_baseline), (set(), set()), label)


@unittest.skipUnless(eh.HAS_CAPSTONE, "capstone not installed")
class AnalyzerOnHandAssembledHandlers(unittest.TestCase):
    def test_x86_guloader_style_eip_skip(self):
        code = bytes.fromhex(
            "8b442404"  # mov eax, [esp+4]          ; EXCEPTION_POINTERS*
            "8b08"  # mov ecx, [eax]            ; ExceptionRecord
            "813903000080"  # cmp dword [ecx], 0x80000003 (breakpoint)
            "7519"  # jne not_ours
            "8b4004"  # mov eax, [eax+4]          ; ContextRecord
            "8b88b8000000"  # mov ecx, [eax+0xb8]       ; Eip
            "0fb65101"  # movzx edx, byte [ecx+1]   ; byte after the int3
            "0190b8000000"  # add [eax+0xb8], edx       ; Eip += delta
            "83c8ff"  # or eax, -1                ; CONTINUE_EXECUTION
            "c20400"  # ret 4
            "31c0"  # not_ours: xor eax, eax
            "c20400"  # ret 4
            "cccc"
        )
        r = eh.analyze_handler(code, 0x10000, False)
        self.assertEqual(r.tracked, {"Eip"})
        self.assertEqual(r.paper_baseline, {"Eip"})
        self.assertTrue(r.continue_execution)

    def test_x86_frame_pointer_and_debug_registers(self):
        code = bytes.fromhex(
            "55"  # push ebp
            "8bec"  # mov ebp, esp
            "8b4508"  # mov eax, [ebp+8]          ; EXCEPTION_POINTERS*
            "8b4804"  # mov ecx, [eax+4]          ; ContextRecord
            "c781c400000000104000"  # mov dword [ecx+0xc4], 0x401000 ; Esp
            "c7411800000000"  # mov dword [ecx+0x18], 0  ; Dr7
            "83c8ff"  # or eax, -1
            "5d"  # pop ebp
            "c20400"  # ret 4
        )
        r = eh.analyze_handler(code, 0x10000, False)
        self.assertEqual(r.tracked, {"Esp", "Dr7"})
        self.assertEqual(r.paper_baseline, {"Esp"})  # the paper's set has no debug registers

    def test_x64_unrelated_struct_write_is_not_context(self):
        code = bytes.fromhex(
            "488b0500100000"  # mov rax, [rip+0x1000]    ; some global object
            "488988f8000000"  # mov [rax+0xf8], rcx      ; NOT a CONTEXT write
            "31c0"  # xor eax, eax
            "c3"  # ret
        )
        r = eh.analyze_handler(code, 0x10000, True)
        self.assertEqual(r.tracked, set())
        self.assertEqual(r.paper_baseline, {"Rip"})  # displacement-only matching false positive

    def test_x64_spill_and_reload_through_stack(self):
        code = bytes.fromhex(
            "48894c2408"  # mov [rsp+8], rcx          ; spill EXCEPTION_POINTERS* to home space
            "4883ec28"  # sub rsp, 0x28
            "488b442430"  # mov rax, [rsp+0x30]       ; reload it
            "488b4008"  # mov rax, [rax+8]          ; ContextRecord
            "4c8bd0"  # mov r10, rax
            "49c782c800000000000000"  # mov qword [r10+0xc8], 0 ; R10
            "4883c428"  # add rsp, 0x28
            "31c0"  # xor eax, eax
            "c3"  # ret
        )
        r = eh.analyze_handler(code, 0x10000, True)
        self.assertEqual(r.tracked, {"R10"})


class FakeLayer:
    """Sparse memory made of byte segments (later writes win); unmapped reads raise
    InvalidAddressException like a Volatility layer."""

    def __init__(self):
        self.segments = []

    def put(self, address, data):
        self.segments.append((address, bytes(data)))

    def put_ptr(self, address, value, ptr=8):
        self.put(address, value.to_bytes(ptr, "little"))

    def read(self, address, size, pad=False):
        out = bytearray()
        cur = address
        while len(out) < size:
            for start, data in reversed(self.segments):
                if start <= cur < start + len(data):
                    take = min(size - len(out), start + len(data) - cur)
                    out += data[cur - start:cur - start + take]
                    cur += take
                    break
            else:
                raise eh.exceptions.InvalidAddressException("fake", cur, "unmapped")
        return bytes(out)


class FakeContext:
    def __init__(self, layers):
        self.layers = layers


def make_plugin(layers):
    plugin = object.__new__(eh.ExceptionHooks)
    plugin._context = FakeContext(layers)
    plugin._config_cache = {}  # no options set
    plugin._rva_cache, plugin._pdb_tables, plugin._pdb_failures = {}, {}, {}
    plugin._export_cache, plugin._proc_modules, plugin._symbol_vads = {}, None, {}
    plugin._layer_pids = {}
    return plugin


class ListWalk(unittest.TestCase):
    """Rebuild the live list from the fixture in a fake layer and walk it like the plugin does."""

    def setUp(self):
        self.cookie = int(PROC["cookie"], 16)
        self.layer = FakeLayer()
        self.head = int(next(r for r in X64 if r["type"] == "list" and r["kind"] == "VEH")["head"], 16)
        veh = [e for e in ENTRIES if e["kind"] == "VEH"]
        for e in veh:
            words = [int(w, 16) for w in e["raw"]]
            for i, w in enumerate(words):
                self.layer.put_ptr(int(e["entry"], 16) + 8 * i, w)
        self.layer.put_ptr(self.head, int(veh[0]["entry"], 16))  # head.Flink
        self.layer.put_ptr(self.head + 8, int(veh[-1]["entry"], 16))  # head.Blink
        self.expected = [int(e["decoded"], 16) for e in veh]
        self.plugin = make_plugin({"proc": self.layer})

    def test_walk_decodes_in_dispatch_order(self):
        entries, problems = self.plugin._walk("proc", self.head, 64, self.cookie)
        self.assertEqual(problems, [])
        self.assertEqual([d for _, _, d in entries], self.expected)

    def test_wrong_head_is_reported(self):
        entries, problems = self.plugin._walk("proc", self.head + 8, 64, self.cookie)
        self.assertTrue(any("Flink.Blink" in p or "loop" in p or "unreadable" in p for p in problems), problems)


UEH = next((r for r in X64 if r["type"] == "ueh"), None)
DISPATCH = next(r for r in X64 if r["type"] == "dispatcher")


@unittest.skipIf(UEH is None, "fixture has no ueh run")
class UnhandledFilterGroundTruth(unittest.TestCase):
    def test_filter_is_stored_encoded_in_one_slot(self):
        self.assertEqual(len(UEH["encoded_hits_rva"]), 1, UEH)
        self.assertEqual(UEH["raw_hits_rva"], [], "filter stored unencoded?")

    def test_decode_gives_the_filter(self):
        cookie = int(PROC["cookie"], 16)
        self.assertEqual(eh.decode_pointer(int(UEH["encode_pointer"], 16), cookie, 64), int(UEH["handler"], 16))

    def test_a_filter_was_already_set_before_ours(self):
        # set by the MSVC C runtime startup code
        self.assertNotEqual(int(UEH["previous"], 16), 0)


class DispatcherGroundTruth(unittest.TestCase):
    def test_native_process_leaves_the_pointer_null(self):
        self.assertIsNotNone(DISPATCH["pointer_slot_rva"])
        self.assertEqual(int(DISPATCH["pointer_value"], 16), 0)


SYSTEM32 = pathlib.Path(r"C:\Windows\System32")
SYSWOW64 = pathlib.Path(r"C:\Windows\SysWOW64")


@unittest.skipUnless((SYSTEM32 / "ntdll.dll").exists(), "needs a Windows host")
class ExportParser(unittest.TestCase):
    """The plugin's own export-table parser against pefile, on real DLLs mapped as images."""

    def mapped(self, path, base):
        import pefile

        pe = pefile.PE(str(path), fast_load=True)
        layer = FakeLayer()
        layer.put(base, pe.get_memory_mapped_image())
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        exports = {e.name.decode(): e for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        return make_plugin({"proc": layer}), exports

    def test_ntdll_dispatcher_pe32plus(self):
        base = 0x7FFA_0000_0000
        plugin, exports = self.mapped(SYSTEM32 / "ntdll.dll", base)
        rva = plugin._export_rva("proc", base, eh.DISPATCHER)
        self.assertEqual(rva, exports[eh.DISPATCHER].address)
        # only when the fixture is from this build
        image = plugin.context.layers["proc"].read(base + int(DISPATCH["rva"], 16), 32)
        if image.hex() == DISPATCH["bytes"]:
            self.assertEqual(rva, int(DISPATCH["rva"], 16))

    @unittest.skipUnless((SYSWOW64 / "KernelBase.dll").exists(), "no SysWOW64")
    def test_32bit_kernelbase_pe32(self):
        base = 0x7600_0000
        plugin, exports = self.mapped(SYSWOW64 / "KernelBase.dll", base)
        name = "SetUnhandledExceptionFilter"
        self.assertEqual(plugin._export_rva("proc", base, name), exports[name].address)

    def test_missing_name(self):
        plugin, _ = self.mapped(SYSTEM32 / "ntdll.dll", 0x7FFA_0000_0000)
        self.assertIsNone(plugin._export_rva("proc", 0x7FFA_0000_0000, "NoSuchExportHopefully"))

    def test_forwarded_export_is_not_code(self):
        plugin, exports = self.mapped(SYSTEM32 / "kernel32.dll", 0x7FFB_0000_0000)
        forwarded = next(name for name, e in exports.items() if e.forwarder)
        self.assertIsNone(plugin._export_rva("proc", 0x7FFB_0000_0000, forwarded))


class DispatcherChecks(unittest.TestCase):
    """Three processes map the same ntdll; patch one of them and see what the plugin says."""

    BASE = int(PROC["ntdll_base"], 16)
    SIZE = int(PROC["ntdll_size"], 16)

    def setUp(self):
        self.rva = int(DISPATCH["rva"], 16)
        self.slot = self.BASE + int(DISPATCH["pointer_slot_rva"], 16)
        self.layers = {}
        for layer_name in ("proc", "peer1", "peer2"):
            layer = FakeLayer()
            layer.put(self.BASE + self.rva, bytes.fromhex(DISPATCH["bytes"]))
            layer.put_ptr(self.slot, 0)
            self.layers[layer_name] = layer
        self.plugin = make_plugin(self.layers)
        self.plugin._export_cache[("ntdll_native", eh.DISPATCHER)] = self.rva
        self.plugin._proc_modules = {
            "ntdll.dll": [(name, self.BASE, self.SIZE) for name in self.layers]
        }
        self.ntdll = eh.VadRange(self.BASE, self.BASE + self.SIZE - 1, r"\Windows\System32\ntdll.dll",
                                 False, "PAGE_EXECUTE_WRITECOPY")

    def run_checks(self, vads=None, wow64=False):
        rows, alerts, note = self.plugin._dispatcher_checks(
            None, 1234, "victim.exe", "proc", vads or [self.ntdll], "native", 64, self.ntdll, wow64
        )
        self.assertIsNone(note)
        return rows, alerts

    def test_clean_dispatcher_is_quiet(self):
        self.assertEqual(self.run_checks(), ([], []))

    def test_inline_patch_is_reported(self):
        self.layers["proc"].put(self.BASE + self.rva, b"\xe9\x00\x10\x00\x00")  # jmp rel32
        rows, alerts = self.run_checks()
        self.assertEqual([r[1][2] for r in rows], ["HOOK"])
        self.assertIn("DIFFERS (2 peers)", rows[0][1][10])
        self.assertIn("starts with a jump", rows[0][1][11])
        self.assertTrue(any("patched" in a for a in alerts))

    def test_pointer_hijack_in_native_process(self):
        shellcode = 0x1_2340_0000
        self.layers["proc"].put_ptr(self.slot, shellcode)
        private = eh.VadRange(shellcode, shellcode + 0xFFF, None, True, "PAGE_EXECUTE_READ")
        rows, alerts = self.run_checks(vads=[self.ntdll, private])
        self.assertEqual([r[1][2] for r in rows], ["DISPPTR"])
        self.assertEqual(rows[0][1][7], "private")
        self.assertIn("UNEXPECTED", rows[0][1][11])
        self.assertTrue(alerts)


X86 = load("harness_x86_26200.9974.jsonl")
X86_PROC = next(r for r in X86 if r["type"] == "process")
X86_ENTRIES = [r for r in X86 if r["type"] == "entry"]


class Wow64GroundTruth(unittest.TestCase):
    """The 32-bit harness, run as a WoW64 process on 26200.9974."""

    def test_decode_32bit(self):
        cookie = int(X86_PROC["cookie"], 16)
        self.assertTrue(X86_ENTRIES)
        for e in X86_ENTRIES:
            self.assertEqual(eh.decode_pointer(int(e["encoded"], 16), cookie, 32), int(e["decoded"], 16), e)

    def test_entry_handler_offset(self):
        offsets = {r["found_at_offset"] for r in X86 if r["type"] == "layout"}
        self.assertEqual(offsets, {hex(eh.LAYOUTS[32]["handler"])})

    def test_list_heads(self):
        heads = {r["kind"]: int(r["head_rva"], 16) for r in X86 if r["type"] == "list"}
        base = heads["VEH"] - eh.LAYOUTS[32]["VEH"]
        self.assertEqual(heads["VCH"] - base, eh.LAYOUTS[32]["VCH"])

    def test_peb32_flags(self):
        flags = int(X86_PROC["cross_process_flags"], 16)
        self.assertTrue(flags & eh.PROCESS_USING_VEH and flags & eh.PROCESS_USING_VCH)

    def test_ueh_encoded_once(self):
        ueh = next(r for r in X86 if r["type"] == "ueh")
        self.assertEqual(len(ueh["encoded_hits_rva"]), 1)
        cookie = int(X86_PROC["cookie"], 16)
        self.assertEqual(eh.decode_pointer(int(ueh["encode_pointer"], 16), cookie, 32), int(ueh["handler"], 16))

    def test_no_dispatcher_pointer_on_x86(self):
        d = next(r for r in X86 if r["type"] == "dispatcher")
        self.assertIsNone(d["pointer_slot_rva"])

    def test_vm_dump_pid_3212(self):
        """Entries from the 26200.8246 VM dump against the harness's DecodePointer output."""
        cookie = 0xD34D197D
        pairs = [(0x1259966D, 0x71062BB0), (0x9F98CBEE, 0xBE0000), (0x9A485A6E, 0x41230),
                 (0x9A4A5DEE, 0x452C0), (0x9A4F8F6E, 0x4E890), (0x9A4A5E6E, 0x452B0),
                 (0x9A485AEE, 0x41220)]
        for encoded, decoded in pairs:
            self.assertEqual(eh.decode_pointer(encoded, cookie, 32), decoded)


class HandlerRowFindings(unittest.TestCase):
    """Findings on one handler row, with three processes mapping the same image."""

    BASE, HANDLER = 0x71030000, 0x71062BB0
    ORIGINAL, STOMP = b"\x8b\xff\x55\x8b\xec" * 8, b"\x31\xc0\xc2\x04\x00" * 8

    def row(self, peer1, peer2, vad):
        # "proc_again" is "proc" under a second layer name
        layers = {}
        for name, code in (("proc", self.STOMP), ("proc_again", self.STOMP), ("peer1", peer1), ("peer2", peer2)):
            layers[name] = FakeLayer()
            layers[name].put(self.HANDLER, code)
        plugin = make_plugin(layers)
        plugin._proc_modules = {"uxtheme.dll": [(n, self.BASE, 0x100000) for n in layers]}
        plugin._layer_pids = {"proc": 1, "proc_again": 1, "peer1": 2, "peer2": 3}
        plugin._owner = lambda proc, vad, address: "uxtheme.dll"
        return plugin._handler_row(None, 1, "x.exe", "proc", [vad], "VEH", "wow64", 32, 0, 0x1000, self.HANDLER)[1]

    def image(self):
        return eh.VadRange(self.BASE, self.BASE + 0xFFFFF, r"\Windows\SysWOW64\uxtheme.dll",
                           False, "PAGE_EXECUTE_WRITECOPY")

    def test_process_is_not_its_own_peer(self):
        row = self.row(self.ORIGINAL, self.ORIGINAL, self.image())
        self.assertNotIn("same", row[10])

    def test_stomp_in_one_process(self):
        row = self.row(self.ORIGINAL, self.ORIGINAL, self.image())
        self.assertEqual(row[10], "DIFFERS (2 peers)")
        self.assertIn("stomped?", row[11])

    def test_same_stomp_in_two_processes_is_still_reported(self):
        row = self.row(self.STOMP, self.ORIGINAL, self.image())
        self.assertEqual(row[10], "mixed (1 same, 1 differ)")
        self.assertIn("stomped?", row[11])

    def test_image_writecopy_is_not_wx(self):
        row = self.row(self.STOMP, self.STOMP, self.image())
        self.assertEqual(row[10], "matches 2 peers")
        self.assertEqual(row[11], "")

    def test_private_rwx_is_wx(self):
        vad = eh.VadRange(self.HANDLER & ~0xFFF, (self.HANDLER & ~0xFFF) + 0xFFF, None, True,
                          "PAGE_EXECUTE_READWRITE")
        row = self.row(self.ORIGINAL, self.ORIGINAL, vad)
        self.assertIn("UNBACKED handler", row[11])
        self.assertIn("writable+executable", row[11])


@unittest.skipUnless(eh.HAS_CAPSTONE, "capstone not installed")
class AnalyzerOn32BitCompilerOutput(unittest.TestCase):
    def analyze(self, entry):
        return eh.analyze_handler(bytes.fromhex(entry["code"]), int(entry["decoded"], 16), False)

    def test_ctxwrite_x86(self):
        r = self.analyze(next(e for e in X86_ENTRIES if e["ours"] == "ctxwrite"))
        self.assertEqual(r.tracked, {"Eip", "Eax", "Dr7"})
        self.assertEqual(r.paper_baseline, {"Eip", "Eax"})  # separate 4-byte stores: no merge on x86
        self.assertTrue(r.continue_execution)

    def test_other_x86_handlers_are_quiet(self):
        for e in X86_ENTRIES:
            if e["ours"] != "ctxwrite":
                r = self.analyze(e)
                self.assertEqual((r.tracked, r.paper_baseline), (set(), set()), e["ours"])


class SymbolFallback(unittest.TestCase):
    """wininit.exe in the VM dump: ntdll's RSDS page was paged out."""

    BASE, SIZE = 0x7FFE61E20000, 0x1F8000

    def setUp(self):
        self.plugin = make_plugin({})
        self.plugin._config_path = "plugins.ExceptionHooks"
        self.plugin._proc_modules = {
            "ntdll.dll": [(n, self.BASE, self.SIZE) for n in ("wininit", "winlogon", "services")],
            "other.dll": [("lsass", self.BASE, 0x1000)],  # same base, different image: never a candidate
        }
        self.tried = []
        self.real = eh.pdbutil.PDBUtility.symbol_table_from_pdb

    def tearDown(self):
        eh.pdbutil.PDBUtility.symbol_table_from_pdb = self.real

    def fake_pdb(self, resident):
        def symbol_table_from_pdb(context, config_path, layer_name, pdb_name, base, size):
            self.tried.append(layer_name)
            if layer_name not in resident:
                raise eh.exceptions.VolatilityException("RSDS not resident")
            return "ntdll_table"
        eh.pdbutil.PDBUtility.symbol_table_from_pdb = staticmethod(symbol_table_from_pdb)

    def test_first_process_borrows_another_processes_ntdll(self):
        self.fake_pdb(resident={"winlogon"})
        self.assertEqual(self.plugin._pdb_table("wininit", "ntdll.pdb", self.BASE, self.SIZE), "ntdll_table")
        self.assertEqual(self.tried, ["wininit", "winlogon"])

    def test_offline_gives_up_without_retrying_every_process(self):
        self.fake_pdb(resident=set())
        self.assertIsNone(self.plugin._pdb_table("wininit", "ntdll.pdb", self.BASE, self.SIZE))
        self.assertIsNone(self.plugin._pdb_table("winlogon", "ntdll.pdb", self.BASE, self.SIZE))
        self.assertNotIn("lsass", self.tried)
        self.assertLessEqual(len(self.tried), eh.MAX_PDB_TRIES)


class OddModules(unittest.TestCase):
    """pe_symbols raises ValueError on a symbol containing '!'."""

    def setUp(self):
        self.plugin = make_plugin({})
        self.plugin._proc_modules = {}
        self.saved = (eh.pe_symbols.PESymbols.get_vads_for_process_cache,
                      eh.pe_symbols.PESymbols.path_and_symbol_for_address)

    def tearDown(self):
        (eh.pe_symbols.PESymbols.get_vads_for_process_cache,
         eh.pe_symbols.PESymbols.path_and_symbol_for_address) = self.saved

    def test_symbol_crash_falls_back_to_module_offset(self):
        def boom(*args, **kwargs):
            raise ValueError("Symbol names cannot contain the symbol differentiator (!)")
        eh.pe_symbols.PESymbols.get_vads_for_process_cache = staticmethod(lambda cache, proc: [(0, 1, "x")])
        eh.pe_symbols.PESymbols.path_and_symbol_for_address = staticmethod(boom)
        vad = eh.VadRange(0x7FF600000000, 0x7FF6000FFFFF, r"\Program Files\App\app.exe", False,
                          "PAGE_EXECUTE_WRITECOPY")
        self.assertEqual(self.plugin._owner(None, vad, 0x7FF600001230), "app.exe+0x1230")

    def test_failed_process_becomes_a_visible_row(self):
        class Proc:
            UniqueProcessId = 4242
            class ImageFileName:
                class vol:
                    count = 15
                @staticmethod
                def cast(*args, **kwargs):
                    return "odd.exe"
        row = eh.ExceptionHooks._error_row(Proc, ValueError("boom"))
        self.assertEqual(row[1][:3], (4242, "odd.exe", "PROCESS"))
        self.assertIn("not fully examined", row[1][11])


class PagedOutProcess(unittest.TestCase):
    """svchost.exe PID 2528 in the VM dump: both list heads and the UEH slot were paged out."""

    def test_unknown_is_shown_but_not_alerted_or_zero(self):
        class Proc:
            UniqueProcessId = 2528
            Cookie = 0x20A2EFA9
            class ImageFileName:
                class vol:
                    count = 15
                @staticmethod
                def cast(*args, **kwargs):
                    return "svchost.exe"
            @staticmethod
            def add_process_layer():
                return "proc"
            @staticmethod
            def has_member(name):
                return name == "Cookie"
            @staticmethod
            def get_is_wow64():
                return False

        ntdll = eh.VadRange(0x7FFE61E20000, 0x7FFE62017FFF, r"\Windows\System32\ntdll.dll", False,
                            "PAGE_EXECUTE_WRITECOPY")
        kernelbase = eh.VadRange(0x7FFE5E7D0000, 0x7FFE5EBCFFFF, r"\Windows\System32\KernelBase.dll", False,
                                 "PAGE_EXECUTE_WRITECOPY")
        plugin = make_plugin({"proc": FakeLayer()})
        plugin._vad_ranges = lambda proc, protect: [ntdll, kernelbase]
        plugin._dispatcher_checks = lambda *a: ([], [], None)
        plugin._symbol_rva = lambda *a: 0x1EA578
        plugin._peb_flags = lambda *a: None
        plugin._instrumentation_callback = lambda proc: None
        rows = list(plugin._process(Proc, None))  # every read fails

        self.assertEqual(len(rows), 1)
        summary = rows[0][1][11]
        self.assertIn("VEH=? VCH=?", summary)
        self.assertIn("VEH list unreadable (paged out?)", summary)
        self.assertIn("UEH unreadable (paged out?)", summary)
        self.assertNotIn("!!", summary)


if __name__ == "__main__":
    unittest.main(verbosity=2)
