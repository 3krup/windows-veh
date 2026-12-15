# windows-veh

**`windows.exceptionhooks`, a Volatility 3 plugin that finds exception handlers malware hides behind in Windows memory dumps.**

📝 Blog post: [Who Handles the Handlers? VEH Memory Forensics in Volatility 3](https://ekrup.xyz/Blog/VEH-Memory-Forensics.html)

## What is this about

Malware often gets control through exception handlers instead of patching code. Patchless AMSI and ETW bypasses, hardware breakpoint hooks, anti-debugging tricks and loaders like GuLoader all register a handler and then cause an exception on purpose. Nothing in the code they target changes, so integrity checks see nothing.

Volatility 3 has no plugin that lists these handlers. This repo adds one. For every process in a memory dump it recovers:

- vectored exception and continue handlers (VEH and VCH), decoded with the process cookie, for both 64-bit and 32-bit (WoW64) processes
- the unhandled exception filter (UEH)
- hooks on `KiUserExceptionDispatcher`, the function every user-mode exception starts in
- the process instrumentation callback
- armed hardware breakpoints (`--debug-registers`)

It then checks each handler. Is its code in a DLL on disk or in private memory? Do its bytes match the same DLL in other processes, or was it stomped? With `--analyze`, which CONTEXT fields does it rewrite?

In the lab test, `malfind` found nothing in the harness process. This plugin recovered all seven handlers at their exact addresses and flagged the unbacked and stomped ones. The blog post walks through the internals, the test and the false positives.

This is a follow-up to [Detecting VEH Debuggers on Windows with Rust](https://ekrup.xyz/Blog/VEH-detecting.html), which does the same on a live system.

## Contents

| Path | What |
|---|---|
| `plugins/windows/exceptionhooks.py` | Volatility 3 plugin `windows.exceptionhooks` |
| `harness/` | Zero-dependency Rust harness: registers handlers from different memory types and prints ground truth as JSON lines |
| `tests/` | Offline tests: pointer decoding and layout vs. live ground truth, list walking, export parsing, dispatcher checks, handler analysis |
| `tests/fixtures/harness_x64_26200.9974.jsonl`, `harness_x86_26200.9974.jsonl` | Ground truth captured on Windows 11 26200.9974 (x64 and WoW64) |

## Status

| Piece | State |
|---|---|
| x64 list layout and pointer decoding | ✅ verified live on 26200.9974 (4/4 entries) |
| PEB `ProcessUsingVCH` follows the list (cleared when empty) | ✅ verified live |
| UEH stored `EncodePointer`-encoded in one kernelbase slot (RVA `0x3b4008`) | ✅ verified live |
| `KiUserExceptionDispatcher` pointer NULL in native processes | ✅ verified live |
| Export parser (offline dispatcher lookup) | ✅ matches `pefile` on real 64-bit ntdll and 32-bit kernelbase |
| Handler analyzer (`--analyze`) | ✅ 7 unit tests on rustc output + hand-assembled x86/x64 |
| Plugin loads and resolves requirements in Volatility 3 2.28.2 | ✅ |
| Plugin run against a memory image | ✅ lab images (26200.8246), x64 and WoW64 harness: all 7 handlers (5 VEH, 1 VCH, UEH) decoded to the exact addresses the harness printed, stomped and unbacked ones flagged, `malfind` found nothing |
| WoW64 (32-bit) layout, decode, PEB32 flags, UEH | ✅ verified live (i686 harness) and in a dump. Native `Wow64PrepareForException` → `wow64.dll` reported without alert |
| "writable+executable" on image handlers | ✅ fixed: image VADs always record `PAGE_EXECUTE_WRITECOPY`, so the check now skips them |
| Consensus compared a process with itself | ✅ fixed: Volatility gives a process a new layer name each time, so peers are now told apart by PID. `mixed` also raises the stomp finding |
| Instrumentation callback field | ❌ unverified on 26200 |

## Use

```text
vol -f mem.raw -p plugins windows.exceptionhooks [--pid PID ...] [--analyze] [--debug-registers] [--all]
        [--no-consensus] [--native-rva RVA] [--wow64-rva RVA] [--native-ueh-rva RVA] [--wow64-ueh-rva RVA]
```

`--analyze` needs `capstone`. The first run needs symbol-server access to look up `LdrpVectorHandlerList` (ntdll) and `BasepCurrentTopLevelFilter` (kernelbase). Offline, pass the `--*-rva` options. WinDbg gives the values: `? ntdll!LdrpVectorHandlerList - ntdll`, `? kernelbase!BasepCurrentTopLevelFilter - kernelbase`. The dispatcher checks need no symbols.

## Harness

```text
cargo build --release --manifest-path harness/Cargo.toml
harness\target\release\veh-testcases.exe image,vch,ctxwrite,ueh [--wait]
```

For a 32-bit (WoW64) build: `rustup target add i686-pc-windows-msvc`, then add `--target i686-pc-windows-msvc`.

Modes `image`, `vch`, `ctxwrite`, `ueh` and `vch-remove` are benign. **`private` and `stomp` are malware-shaped on purpose** (an RX private allocation, an overwritten DLL entry point). Run them only in a lab VM, because an EDR should alert on them. No handler ever handles a real exception.

## Tests

```text
pip install volatility3 capstone
python -m unittest discover -s tests -v
```

44 tests. The export-parser tests read the real DLLs from `C:\Windows`, so they're skipped on other platforms.

## Prior art

Case, Sellers, McDonald, Moreira and Richard, *Defeating EDR Evading Malware with Memory Forensics* (DEF CON 32, 2024), describe `windows.veh`, `windows.ueh` and `windows.debugregisters`. Only `debugregisters` ships with Volatility 3. This repo is an independent open implementation. It adds VCH, WoW64, `KiUserExceptionDispatcher` hook checks, instrumentation callbacks, cross-process byte consensus and a data-flow-aware handler analysis. See the [blog post](https://ekrup.xyz/Blog/VEH-Memory-Forensics.html) for the comparison.

## License

MIT
