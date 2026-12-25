# HearthAV Division Audit: Binary, Bytecode & Kernel Sensor Analysis

**Division:** Binary, Bytecode & Kernel Sensor Analysis (HearthAV Next-Gen R&D)  
**Date:** 2026-12-18  
**Audit Scope:**
- [`HearthAV/inspection.py`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/inspection.py)
- [`HearthAV/behavior.py`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/behavior.py)
- [`HearthAV/core/bpf/sensor.bpf.c`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/sensor.bpf.c)
- [`HearthAV/core/bpf/gate.bpf.c`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/gate.bpf.c)
- [`HearthAV/lsm/policy.h`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/lsm/policy.h)
- Cross-referenced integration surfaces: [`scanner.py`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/scanner.py), [`engine.c`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/engine.c), [`core/bpf/self.bpf.c`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/self.bpf.c), [`sensor/policy.h`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/sensor/policy.h), [`sensor/event.h`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/sensor/event.h), [`core/crates/hearth-bpf/src/live.rs`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-bpf/src/live.rs), [`core/crates/hearth-bpf/src/labels.rs`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-bpf/src/labels.rs), [`core/crates/hearth-fusion/src/rules.rs`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/rules.rs), [`core/bins/hearth-scan-worker/src/main.rs`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/src/main.rs)

---

## Executive Summary

HearthAV exhibits strong defensive engineering fundamentals—strict sandboxing (`seccomp` + Landlock in `engine.c`), CO-RE eBPF LSM hooks with verifier-safe bounds (`gate.bpf.c`, `sensor.bpf.c`), TOCTOU-resistant `O_PATH`/`O_NOFOLLOW` pinning, and ring-buffer drop accounting. However, against modern Linux malware, living-off-the-land toolchains, and nation-state APT tradecraft, **five systemic architectural blind spots** allow complete evasion across static, behavioral, and kernel layers:

1. **String-Gated Static Binary Analysis (`inspection.py` + `hearth-scan-worker`)**: ELF inspection relies almost exclusively on plaintext ASCII substring co-occurrence (`memfd_create`, `curl_easy_perform`, `.ssh/id_`, `UPX!`). Stripped static ELFs (C/C++/Go/Rust/Nim/Zig) invoking direct inline syscalls (`syscall`, `int 0x80`, `svc #0`) achieve **0% static heuristic detection**.
2. **Self-Defeating Packer/Entropy Gate (`inspection.py:439–456`)**: `elf_packed_or_high_entropy()` requires a packed/high-entropy ELF to **also** contain plaintext `_ELF_SUSPICIOUS` strings, `STORES` strings, or a static `PT_LOAD` RWX segment—an explicit contradiction for any packed/encrypted binary with a clean `R+X`/`R+W` unpacker stub. Wiping `UPX!`/`UPX0`/`UPX1`, placing ciphertext in `.rodata`/overlays, or padding the first 64 KiB of `PT_LOAD(PF_X)` guarantees evasion.
3. **Kernel Syscall ABI & Telemetry Blind Spots (`sensor.bpf.c`, `self.bpf.c`)**:
   - `on_syscall` (`sensor.bpf.c:602–635`) hardcodes x86-64 syscall numbers and filters `regs->cs != 0x33`, silently ignoring **100% of 32-bit ELF syscalls** and **nearly all 64-bit `int 0x80` / x32 syscalls** (only `io_uring_setup` shares ID 425).
   - `userfaultfd`, `process_vm_readv`, and `pidfd_getfd` are completely unmonitored. `io_uring` direct descriptors (`IORING_OP_OPENAT_DIRECT`) evade `/proc/<pid>/fd` entirely, and `IORING_SETUP_SQPOLL` worker threads break `proc_lineage_map` attribution.
   - All file-mutation hooks in `sensor.bpf.c` (`on_open`, `on_path_unlink`, `on_path_rename`, `on_path_truncate`, etc.) gate solely on `monitored()` (`1000 <= uid < 60000`), leaving **all root/service (`uid < 1000`) persistence writes completely unobserved**.
   - `self.bpf.c:guard_request()` only audits 5 of 30+ eBPF program types—completely blind to `XDP`, `SCHED_CLS`/`SCHED_ACT` (TC), `SOCKET_FILTER` (BPFDoor), `TRACEPOINT`, `CGROUP_*`, `EXT`, and `STRUCT_OPS` implants.
4. **Downloads Gate, Persistence Policy & Argument-Parser Bypasses (`gate.bpf.c`, `policy.h`, `behavior.py`)**:
   - `gate.bpf.c` caps enrolled interpreters at `INTERPRETERS = 8` (`supported_reader` excludes `awk`/`gawk`, `lua`/`luajit`, `java`, `wasmtime`, `busybox`, `deno`, `bun`, `tclsh`, `sed`).
   - Non-interpreter utilities trivially smuggle payloads out of Downloads via `cat ~/Downloads/p.py | python3` or `mv ~/Downloads/p.py ~/p.py && python3 ~/p.py`.
   - `gate.bpf.c:191–197` permits anonymous `RW -> RX` (`mmap(RW)` + `mprotect(RX)`) for non-granted processes and browser-granted processes, enabling fileless userland-exec without `memfd_create` or `execveat`.
   - `policy.h:91,123` uses `TREE(rel, ".config/systemd/user")` and `TREE(rel, ".local/share/systemd/user")`, which **fail to match `user-generators`** (`'-' != '/'`), and omits `.pam_environment`, `.xinitrc`, `.xprofile`, `.xsession*`, and GNOME extensions.
   - `behavior.py:process_rules()` is bypassed by flag-with-argument (`python3 -W ignore ~/Downloads/p.py`), combined short flags (`bash -ic`, `python3 -uc`), >16 leading flags, and `<250 ms` execution windows.
5. **Total Bytecode Blindness (PYC, WASM, JVM `.class`/`.jar`, Lua/LuaJIT, eBPF ELF)**:
   - `scanner.py:785–786` immediately returns `[]` for non-ELF/non-MZ files absent from `SCRIPT` (missing `.pyc`, `.wasm`, `.class`, `.jar`, `.luac`, `.ljbc`).
   - `engine.c:259–260` silently aborts `inspect_layer()` whenever control bytes exceed `1 + length / 16` (6.25%), causing libclamav's layer callback to skip all compiled bytecode inside archives (`.jar`, `.pyz`, `.zip`).
   - `inspection.binary()` does not recognize `e_machine == EM_BPF (247)` relocatable eBPF objects.

---

## 1. Stripped Static ELF Binaries & Direct Inline Syscalls

### 1.1 Exact Static Pipeline Behavior

When [`scanner.py:rules()`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/scanner.py#L768-L785) encounters an ELF binary (`data.startswith(b"\x7fELF")`), it routes exclusively to [`inspection.py:binary()`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/inspection.py#L477-L495) and returns immediately. For binaries > 8 MiB (`BINARY_BUDGET = 16 * 512 KiB`), [`scanner.py:_samples()`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/scanner.py#L818-L838) reads 8 spaced 1 MiB windows.

Every detection rule in `inspection.binary()` depends on **plaintext ASCII string literals**:

| Rule (`inspection.py`) | Lines | Required Trigger | Stripped Static Bypass |
|---|---|---|---|
| In-memory execution | L480–481 | `b"memfd_create"` AND (`b"fexecve"` \| `b"/proc/self/fd/"`) | Direct `syscall(319)` + `syscall(322, fd, "", ..., AT_EMPTY_PATH)` has zero strings |
| `WX_LOADER` | L482–486 | `wx_segment()` AND (`b"memfd_create"` \| `b"/proc/self/fd/"` \| (`b"mprotect"` & `b"dlopen"`)) | Direct `syscall(10)` (`mprotect`) or `PT_GNU_STACK(PF_X)` with zero symbol names |
| `PACKED_BINARY` | L487–488 | `(UPX \| entropy > 7.2)` AND (`wx_segment` \| `STORES` \| `_ELF_SUSPICIOUS`) | See §2; clean `R+X`/`R+W` + encrypted strings = 0 hits |
| `IMDS_HARVEST` | L489–490 | Plaintext IP/host (`169.254.169.254`) AND keyword (`iam`, `token`, ...) | Raw 32-bit `sin_addr = 0xfea9fea9` immediate + XOR-decoded HTTP path |
| `SECRET_STORES` | L491–495 | 2+ `STORES` families AND 1 of 7 hardcoded net strings (`curl_easy_perform`, `reqwest::`, `net/http.(*client).post`, etc.) | Raw `socket`/`connect`/`send`, stripped Rust (`strip="symbols"`), Zig `std.http`, Go `-ldflags="-s -w"`, stack-built strings |

### 1.2 Brittle Direct-Syscall YARA Signatures in `hearth-scan-worker`

In [`core/bins/hearth-scan-worker/src/main.rs:33–49`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bins/hearth-scan-worker/src/main.rs#L33-L49), `elf_direct_syscall_shellcode` attempts to catch inline syscalls via three hardcoded byte literals:
- `$syscall_memfd = { 48 c7 c0 3f 01 00 00 0f 05 }` (`mov rax, 319; syscall`)
- `$syscall_execveat = { 48 c7 c0 42 01 00 00 0f 05 }` (`mov rax, 322; syscall`)
- `$syscall_mprotect = { b8 0a 00 00 00 0f 05 }` (`mov eax, 10; syscall`)

**Why this fails against real compilers and trivial assembly variations:**
1. **32-bit zero-extending `mov eax` (5 bytes vs 7 bytes)**: GCC, Clang, Rust (`asm!`), Zig (`std.os.linux.syscall*`), and Go emit `b8 3f 01 00 00` (`mov eax, 319`) and `b8 42 01 00 00` (`mov eax, 322`), never `48 c7 c0 ...`.
2. **Intervening argument setup instructions**: Compilers interleave `mov rdi, ...`, `xor esi, esi`, `mov r10, rcx` between loading `eax` and executing `0f 05`, breaking contiguous byte-pattern matching.
3. **Alternative register initialization**: `push 10; pop rax; syscall`, `lea eax, [rbx+319]`, or runtime syscall-number arithmetic.
4. **Alternative syscall instructions**:
   - Legacy IA32 `int 0x80` (`cd 80`) / `sysenter` (`0f 34`) — **completely absent** from both `inspection.py` and `hearth-scan-worker`.
   - ARM64 `svc #0` (`01 00 00 d4` with syscall number in `x8`) — **completely absent**.

### 1.3 Language-Specific Stripped Static Blind Spots

- **C/C++ (`-static -s` / `-nostdlib`)**: Produces a single `PT_LOAD(PF_R|PF_X)` + `PT_LOAD(PF_R|PF_W)` ELF with zero `PT_DYNAMIC`, zero `.dynsym`, zero libc symbol strings.
- **Zig (`zig build-exe -O ReleaseSmall -fstrip`)**: Compiles pure-Linux syscalls (`std.os.linux.syscall6`) with zero libc dependency into ~8–25 KiB static ELFs with zero symbol strings.
- **Rust (`panic=abort`, `lto=true`, `strip=symbols`, `rustix`/raw `asm!`)**: Strips `reqwest::` and crate symbols completely; `std::net::TcpStream` or `ureq` emits none of the 7 `SECRET_STORES` strings.
- **Go (`CGO_ENABLED=0 go build -ldflags="-s -w"` + `garble`)**: Uses direct `syscall.RawSyscall` (no libc wrapper names); obfuscated/stripped builds remove `net/http.(*Client).Post` symbol names and push binary size > 8 MiB, triggering `BINARY_BUDGET` window gaps.
- **Nim (`nim c -d:release --passL:-static --passL:-s`)**: Static musl binary with compile-time string obfuscation macros yields zero plaintext markers.

### 1.4 Structural ELF Parser Gaps in `inspection.py:wx_segment()`

In [`inspection.py:223–240`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/inspection.py#L223-L240):
- **512 KiB Program Header Cutoff (L233)**: If `e_phoff + e_phentsize * e_phnum > 524288` (valid in ELF spec when headers are placed at EOF or after a large prefix), `wx_segment()` silently returns `False`.
- **`PT_GNU_STACK` Ignored (L238)**: Only checks `kind == 1` (`PT_LOAD`). An executable stack (`kind == 0x6474e551` with `PF_X`) is never flagged.
- **Zero Structural Anomaly Features**: No inspection of `e_shoff == 0` / `e_shnum == 0` (wiped section table), missing `PT_DYNAMIC` / import starvation, `e_entry` outside first `PT_LOAD(PF_X)`, or anomalous `p_memsz >> p_filesz` ratios.

---

## 2. Packed & Encrypted Payloads with Wiped Headers

### 2.1 The Self-Defeating String Gate in `elf_packed_or_high_entropy()`

Examine [`inspection.py:439–456`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/inspection.py#L439-L456):

```python
def elf_packed_or_high_entropy(data):
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return False
    has_upx = b"UPX!" in data or (b"UPX0" in data and b"UPX1" in data)
    high_entropy = False
    if not has_upx:
        sample = _elf_exec_sample(data)
        high_entropy = len(sample) >= 256 and _shannon_entropy(sample) > 7.2
    if not (has_upx or high_entropy):
        return False
    content = data.lower()
    suspicious = (
        wx_segment(data)
        or multiple_stores(content)
        or any(marker in content for marker in _ELF_SUSPICIOUS)
    )
    return suspicious
```

**Root Cause (Architectural Contradiction):**
Even if `has_upx` or `high_entropy` evaluates to `True`, the function returns `False` unless `wx_segment(data)` OR plaintext `STORES` OR plaintext `_ELF_SUSPICIOUS` strings are found in the packed binary.
- Any competent packer or crypter encrypts/compresses the original binary's `.rodata`/`.data`, eliminating 100% of `STORES` and `_ELF_SUSPICIOUS` strings.
- A modern Linux unpacker stub maps memory with `mmap(PROT_READ|PROT_WRITE)`, decrypts/decompresses, then calls `mprotect(PROT_READ|PROT_EXEC)` (via direct `syscall`—no `"mprotect"` string), using standard `PT_LOAD(PF_R|PF_X)` and `PT_LOAD(PF_R|PF_W)` segments (`wx_segment(data) == False`).
- **Consequence**: `elf_packed_or_high_entropy()` **deterministically returns `False`** on every properly packed/encrypted ELF without a static RWX segment.

### 2.2 Wiped UPX Headers

- `inspection.py:443` looks for `b"UPX!"` or (`b"UPX0"` and `b"UPX1"`).
- `hearth-scan-worker:113–126` (`elf_packed_upx_suspicious`) requires `UPX!` AND (`UPX0` or `UPX1`).
- On Linux, UPX's decompressor stub executes directly from `PT_LOAD` program headers and does **not** require section headers (`UPX0`/`UPX1`) or the `UPX!` signature bytes to unpack at runtime. Zeroing `UPX!` and stripping section headers immediately disables both checks.

### 2.3 `_elf_exec_sample()` Coverage & Entropy Dilution Blind Spots

In [`inspection.py:407–437`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/inspection.py#L407-L437):
1. **First-64-KiB Executable-Only Window**: `_elf_exec_sample()` reads at most `65536` bytes from the start of `PT_LOAD(PF_X)`.
   - **Encrypted `.rodata` / `.data` bypass**: Placing an AES-GCM/ChaCha20/LZMA payload in a non-executable `PT_LOAD(PF_R)` or `PT_LOAD(PF_R|PF_W)` segment leaves `_elf_exec_sample()` measuring only the small low-entropy unpacker stub (`H ≈ 5.5–6.2 < 7.2`).
   - **ELF Overlay bypass**: Appending encrypted payload bytes after the final `PT_LOAD` segment (read at runtime via `/proc/self/exe` or `open(argv[0])`) is completely invisible to `_elf_exec_sample()`.
   - **Offset padding bypass**: Placing 64 KiB of benign code or low-entropy padding at the beginning of `PT_LOAD(PF_X)` before the encrypted payload pushes the ciphertext outside `limit=65536`.
2. **Entropy Dilution / Low-Entropy Encoding**:
   - Single-window Shannon entropy `> 7.2` is defeated by Base64 (`H ≤ 6.0`), Hex (`H ≤ 4.0`), nibble-splitting, or interleaving ~25% zero/ASCII bytes into ciphertext (`H ≈ 6.7–6.9`).
3. **Missing Packer/Crypter Structural Signals**:
   - **Import Starvation**: Packed binaries typically have 0–4 dynamic imports (`mmap`, `mprotect`, `munmap`, `exit`) or `PT_DYNAMIC` absent, compared to dozens/hundreds in normal dynamically linked binaries of equivalent size.
   - **Virtual-to-File Size Expansion**: Packers like UPX declare an empty `PT_LOAD` segment with `p_filesz == 0` and large `p_memsz` (e.g., 1–20 MiB) to reserve unpacking space. Not inspected.
   - **Section/Segment Entropy Variance**: Benign ELFs have low-entropy `.text` (~6.0–6.5) and `.rodata` (~4.5–5.5); encrypted-data implants exhibit sharp high-entropy spikes (`H > 7.6`) in `.rodata`/`.data`/overlay segments.

---

## 3. Runtime & Kernel Sensor Blind Spots

### 3.1 Syscall ABI Bypass in `sensor.bpf.c:on_syscall` (CRITICAL)

Examine [`core/bpf/sensor.bpf.c:601–635`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/sensor.bpf.c#L601-L635):

```c
// Native x86-64 syscall ABI. Skip IA32 compatibility calls with overlapping IDs.
SEC("tp_btf/sys_enter")
int BPF_PROG(on_syscall, struct pt_regs *regs, long id) {
    ...
    switch (id) {
    case __NR_memfd_create: kind = MEMFD; break;       // 319
    case __NR_execveat: kind = EXECVEAT; break;        // 322
    case __NR_ptrace: kind = PTRACE; break;            // 101
    case __NR_process_vm_writev: kind = VM_WRITEV; break; // 311
    case __NR_io_uring_setup: kind = IO_URING; break;  // 425
    case __NR_init_module:                             // 175
    case __NR_finit_module: kind = MODULE; break;      // 313
    case __NR_unshare: ...                             // 272
    case __NR_mmap:                                    // 9
    case __NR_mprotect:                                // 10
    case __NR_pkey_mprotect: ...                       // 329
    default: return 0;
    }
    if (regs->cs != 0x33) return 0;
```

**Three Distinct ABI Evasions:**
1. **32-bit ELF Binaries (`regs->cs == 0x23`)**: On standard x86-64 Linux distributions (`CONFIG_IA32_EMULATION=y`), a 32-bit ELF runs with `__USER32_CS (0x23)`. Line 626 **silently drops 100% of `on_syscall` telemetry** (`memfd_create`, `execveat`, `ptrace`, `process_vm_writev`, `io_uring_setup`, `mmap(RWX)`, `mprotect(PROT_EXEC)`, `unshare(CLONE_NEWUSER)`, `init_module`).
2. **64-bit ELF Invoking `int 0x80` (`entry_INT80_compat`)**: Executing `int 0x80` from 64-bit mode retains `CS = 0x33`, but dispatches through the **IA32 syscall table** (`ptrace=26`, `mprotect=125`, `mmap2=192`, `unshare=310`, `process_vm_writev=348`, `memfd_create=356`, `execveat=358`). None of these match the x86-64 `switch (id)` constants (except `io_uring_setup=425`), bypassing `on_syscall` completely.
3. **x32 ABI (`id | 0x40000000`) & Non-x86-64 Architectures**: On kernels with `CONFIG_X86_X32_ABI=y`, bit 30 is set on `id`, missing all `switch` cases. On `aarch64` (`svc #0`), `sensor.bpf.c` does not compile/operate due to hardcoded x86-64 `pt_regs` (`di, dx, r10, cs`) and `<asm/unistd_64.h>`.

### 3.2 `io_uring` & `userfaultfd` Blind Spots

| Primitive | `sensor.bpf.c` | `gate.bpf.c` | `behavior.py` | Exploitation Impact |
|---|---|---|---|---|
| **`io_uring` direct descriptors (`IORING_OP_OPENAT_DIRECT`, `IORING_OP_SOCKET` w/ `file_index`)** | Only logs `io_uring_setup` (no alert in `hearth-fusion` unless process already has `download`/`userns`/`module` taint, [`rules.rs:319–327`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-fusion/src/rules.rs#L319-L327)) | `security_file_open` still fires if inline, but `IORING_SETUP_SQPOLL` runs in `iou-sqp` kthread (different `tgid`/`start_boottime`) | **100% blind**: Direct descriptors never appear in `/proc/<pid>/fd/`, blinding `fd_observations()` (L330–355) and `still_connected()` | Secret reads + TCP C2 leave `/proc/<pid>/fd` empty; `IORING_SETUP_SQPOLL` decouples `proc_lineage_map` taint (`DOWNLOAD_ORIGIN`, `SCRIPT_HOST`, `AGENT_LINEAGE`, `quarantine_lineage_map`) |
| **`userfaultfd` (`__NR_userfaultfd = 323`)** | **Completely unhooked** (omitted from L606–625 despite being blocked in `engine.c:80`) | Unhooked | Unmonitored | Enables TOCTOU page-fault stalling against userspace scanners, stealthy anonymous code hydration via `UFFDIO_COPY`, and kernel LPE heap race widening |

### 3.3 `ptrace`, `process_vm_writev`, `process_vm_readv`, `pidfd_getfd`, `LD_AUDIT`, `GCONV_PATH`

- **Missing Memory/FD-Theft Syscalls (`sensor.bpf.c:606–625`)**: `process_vm_readv` (`__NR_process_vm_readv = 310`, direct memory exfiltration of keys/cookies) and `pidfd_getfd` (`__NR_pidfd_getfd = 438`, stealing open credential/socket FDs from sibling processes) are **completely absent**.
- **Ungranted Process Exposure (`gate.bpf.c:281–291`)**: `hearth_ptrace` only denies `PTRACE_MODE_ATTACH` when `image_rights(rule, target) != 0`. Ungranted desktop processes (`bash`, `ssh-agent`, `gpg-agent`, desktop session daemons, Python/Node processes) can be attached to and injected into freely.
- **`PTRACE_MODE_READ` Allowed (`gate.bpf.c:285`)**: Reading `/proc/<pid>/environ` (which uses `PTRACE_MODE_READ_FSCREDS`, not `ATTACH`) of a granted process is permitted, leaking `AWS_*`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, and `SSH_AUTH_SOCK` environment secrets.
- **`LD_AUDIT` & `GCONV_PATH`**:
  - Absent from `inspection.py`, `scanner.py` (`LOADER` only matches `ld_preload`), `hearth-scan-worker`, `behavior.py`, and `sensor.bpf.c`.
  - In non-managed mode (or for root/system services `uid < 1000`), loading attacker `.so` files from `~/.local/lib/` or `~/work/` via `LD_AUDIT` or `GCONV_PATH` triggers **zero** `gate.bpf.c` blocks, **zero** `sensor.bpf.c` alerts, and **zero** `behavior.py:mapping_rules()` alerts (since `mapping_rules()` lines 262–276 only flags `TEMP_DIRS` or `HOME/... (deleted)`!).
  - Even in managed mode, `/etc/ld.so.conf.d/` is absent from `sensor/policy.h:etc_class()` and `scanner.py:STARTUP`.

### 3.4 Privileged Root/Service Persistence, PAM, `systemd-generators`, `udev` Rules

**Critical Finding 1 — Root (`UID < 1000`) File-Mutation Blind Spot in `sensor.bpf.c`:**
In [`sensor.bpf.c:424–533`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/sensor.bpf.c#L424-L533), **every file open and mutation hook** (`on_open`, `on_path_unlink`, `on_path_rename`, `on_path_truncate`, `on_file_truncate`, `on_inode_unlink`, `on_inode_rename`, `resized`) gates exclusively on `monitored()` (`1000 <= uid < 60000`). `privileged_audit()` is **never called** on file writes. Furthermore, in `on_syscall` (L628–629), `privileged_audit()` omits `EXECVEAT`, `RWX`, `MPROTECT`, `ANON_EXEC`, and `USERNS`.
- **Impact**: Any root process or post-LPE implant modifying `/etc/ld.so.preload`, `/etc/cron.d/`, `/etc/systemd/system/`, `/etc/pam.d/`, `/etc/udev/rules.d/`, or `/etc/systemd/system-generators/` emits **zero kernel sensor telemetry**.

**Critical Finding 2 — Exact Persistence Path Gaps across `sensor/policy.h`, `lsm/policy.h`, and `scanner.py`:**

| Persistence Mechanism | `sensor.bpf.c` (`etc_class`/`home_class`/`local_class`) | `gate.bpf.c` (`lsm/policy.h`) | `scanner.py:STARTUP` |
|---|---|---|---|
| **PAM (`/etc/pam.d/`, `/usr/lib/.../security/`)** | **Blind** (not in `etc_class`, root unmonitored) | **Blind** (not in `policy.h`) | **Blind** |
| **`~/.pam_environment`** | **Blind** (not in `labels.rs`) | **Blind** (missing from `policy.h:136–148`) | Watched (polling only) |
| **System `systemd-generators` (`/etc/systemd/system-generators/`, `/run/systemd/system-generators/`, `/usr/lib/systemd/system-generators/`)** | **Blind** (`etc_class` only catches `/etc/systemd` for `uid>=1000`; `/run` & `/usr/lib/systemd` absent) | **Blind** | **Blind** (only watches `/etc/systemd/system`) |
| **User `systemd-generators` (`~/.config/systemd/user-generators/`, `~/.local/share/systemd/user-generators/`, `/run/user/$UID/systemd/user-generators/`)** | **Partial/Blind**: `.local/share/systemd/user-generators` **misses** `local_class` (`fourth == USER_DIR`, `"user"` != `"user-generators"`); `/run/user/` blind | **BYPASSED**: [`lsm/policy.h:91,123`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/lsm/policy.h#L91-L125) checks `TREE(rel, ".config/systemd/user")` and `TREE(rel, ".local/share/systemd/user")` — `TREE` requires `'/'` or `'\0'` immediately after `user`, so `user-generators` returns `OTHER`! | Watched `~/.config/` & `~/.local/share/` (polling only); `/run/user/` blind |
| **`udev` rules (`/etc/udev/rules.d/`, `/run/udev/rules.d/`, `/usr/lib/udev/rules.d/`)** | **Blind** (`udev` absent from `labels.rs` & `etc_class`) | **Blind** | **Blind** |
| **X11 / GNOME session (`~/.xprofile`, `~/.xinitrc`, `~/.xsession*`, `~/.config/autostart-scripts`, `~/.local/share/gnome-shell/extensions`)** | **Blind** | **Blind** (missing from `lsm/policy.h`!) | Watched (polling only) |
| **`/etc/ld.so.conf.d/`, `/etc/profile.d/`, `/etc/sudoers.d/`, `/etc/tmpfiles.d/`, `/etc/modules-load.d/`** | **Blind** | **Blind** | **Blind** |

### 3.5 eBPF Implant Blind Spots (`self.bpf.c`)

In [`core/bpf/self.bpf.c:37–49`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/bpf/self.bpf.c#L37-L49), `guard_request()` audits `BPF_PROG_LOAD` **only** for 5 program types (`LSM`, `KPROBE`, `RAW_TRACEPOINT`, `RAW_TRACEPOINT_WRITABLE`, `TRACING`):
1. **Unmonitored Attack-Grade eBPF Program Types**:
   - `BPF_PROG_TYPE_XDP`, `BPF_PROG_TYPE_SCHED_CLS`, `BPF_PROG_TYPE_SCHED_ACT` (TC/XDP covert C2 & BPFDoor-class magic-packet implants).
   - `BPF_PROG_TYPE_SOCKET_FILTER` (classic/eBPF packet backdoors, usable with `CAP_NET_RAW`).
   - `BPF_PROG_TYPE_TRACEPOINT` (distinct from `RAW_TRACEPOINT`; can hook `syscalls/sys_enter_*` silently!).
   - `BPF_PROG_TYPE_CGROUP_SKB`, `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`, `BPF_PROG_TYPE_SOCK_OPS`, `BPF_PROG_TYPE_SK_MSG`, `BPF_PROG_TYPE_NETFILTER` (traffic redirection / credential interception).
   - `BPF_PROG_TYPE_EXT` (`freplace` attaching directly to other BPF programs) and `BPF_PROG_TYPE_STRUCT_OPS` (kernel TCP/sched hooks).
2. **No `__NR_bpf` Monitoring on Non-LSM Boots**: `sensor.bpf.c:on_syscall` does not include `__NR_bpf`, so non-LSM deployments have zero eBPF load visibility.
3. **Root Exemption in Self-Defense (`self.bpf.c:22`)**: `armed()` returns `0` for `uid == 0`, allowing a root-level implant to modify HearthAV's `enrolled_uids`/`rules`/`self_protect_cfg` maps or detach HearthAV's `bpf_link`s via `BPF_LINK_DETACH` without triggering `SELF_DEFENSE`.

### 3.6 `memfd_create` / `execveat` & Anonymous `RW -> RX` Execution Gaps

- **Non-Managed Mode**: [`lsm/policy.h:45–53`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/lsm/policy.h#L45-L53) only blocks `/memfd:`, `/tmp/`, `/var/tmp/`, `/dev/shm/` execution when `managed_readers(rule)` is active (`rule->core && rule->readers[0].ino`).
- **Anonymous `RW -> RX` Userland-Exec Bypass (`gate.bpf.c:191–197`)**:
  ```c
  if (anonymous || !file) {
      if (managed && (prot & PROT_WRITE)) return deny(MAPPING);
      return 0;
  }
  ```
  Even in strict managed mode, any non-granted process (and any browser-granted process at L182) can allocate `mmap(PROT_READ|PROT_WRITE|MAP_ANONYMOUS)`, write shellcode or reflectively map an ELF (Userland Exec / ULX), and call `mprotect(PROT_READ|PROT_EXEC)`—**completely bypassing `gate.bpf.c` without ever calling `memfd_create` or `execveat`**!
- **`behavior.py:mapping_rules()` (`behavior.py:267–270`)**: Explicitly ignores anonymous mappings (`fields[4] == b"0"`) and `/memfd:` mappings (`path.startswith("/memfd:")`). `dynamic()` only flags simultaneous `rwxp` (`wx = any(b"w" in f[1] for f in code)`), not `rw-p -> r-xp` transitions.

### 3.7 Interpreter & Argument Bypasses of Downloads Execution Gates

1. **8-Interpreter Cap & Unlisted System Interpreters ([`gate.h:8`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/lsm/gate.h#L8), [`live.rs:1109–1153`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/core/crates/hearth-bpf/src/live.rs#L1109-L1153))**:
   - `INTERPRETERS` is hardcoded to `8` (and `3` in legacy `lsm/config.c`: `python3`, `bash`, `dash`).
   - `supported_reader()` only permits `bash`, `dash`, `zsh`, `fish`, `ksh`, `python3[.x]`, `node`, `nodejs`, `perl`, `ruby[x.y]`, `php[x.y]` with canonical paths `< 64` bytes.
   - **Direct Bypasses (root-owned system binaries rejected/unlisted by `supported_reader`)**:
     - `gawk -f ~/Downloads/p.awk` / `mawk -f ~/Downloads/p.awk` (full scripting + `system()` + `/inet/tcp/` sockets)
     - `lua ~/Downloads/p.lua` / `luajit ~/Downloads/p.ljbc` (LuaJIT FFI gives raw syscall execution!)
     - `java -jar ~/Downloads/p.jar` / `jshell ~/Downloads/p.jsh`
     - `wasmtime ~/Downloads/p.wasm` / `wasmer`
     - `busybox sh ~/Downloads/p.sh` / `tcsh` / `tclsh` / `deno` / `bun` / `pypy3` / `pwsh`
     - `sed -f ~/Downloads/p.sed` (GNU `e` flag executes shell commands), `make -f ~/Downloads/Makefile`, `gdb -x ~/Downloads/p.gdb`, `vim -S ~/Downloads/p.vim`
     - Any interpreter with path ≥ 64 bytes (Nix `/nix/store/...`, pyenv/conda/nvm/AppImage).
2. **Trivial Smuggling Out of Downloads (`gate.bpf.c:245, 336–338`)**:
   - **Pipe Smuggling**: `cat ~/Downloads/evil.py | python3` (or `base64 -d ~/Downloads/evil.b64 | bash`). `cat`/`base64` is not in `rule->readers`, so `check_interpreter()` returns `0` on `file_open`; `python3` reads stdin from an anonymous pipe, bypassing `gate.bpf.c` completely.
   - **Move/Copy Smuggling**: `mv ~/Downloads/evil.py ~/evil.py && python3 ~/evil.py` or `cp ~/Downloads/evil.py ~/evil.py && python3 ~/evil.py`. In `gate.bpf.c:336–338`, `hearth_rename` ONLY blocks moving out of Downloads if `check_interpreter(rule, buf)` is true—`/usr/bin/mv` and `/usr/bin/cp` are **not interpreters**, so both succeed and `gate.bpf.c` does not consult `sensor.bpf.c`'s `origins` taint map!
3. **`behavior.py:process_rules()` Argument Parsing Bypasses ([`behavior.py:198–231`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/behavior.py#L198-L231))**:
   - **Option-argument desynchronization (L217–230)**: `python3 -W ignore ~/Downloads/evil.py` or `bash -o pipefail ~/Downloads/evil.sh` treats `ignore`/`pipefail` as the script filename and executes `break` at L230, never inspecting `~/Downloads/evil.py`.
   - **Combined short flags (L200)**: `bash -ic "..."`, `bash -xc "..."`, `python3 -uc "..."`, `python3 -Bc "..."`, `node --eval="..."`, `perl -E "..."` all miss the exact tuple `(b"-c", b"-lc", b"-ec", b"-e", b"--eval")`.
   - **16-arg truncation (L199)**: `args[1:17]` misses payloads preceded by 16 harmless flags (`python3 -B -B ... -c ...`).
   - **Stdin without `-` (L211)**: `python3 < ~/Downloads/evil.py` or `cat ... | python3` has no `b"-"` argument, skipping `PIPED_INTERPRETER`.
   - **Short-lived process / PID-spray race (`behavior.py:392–395, 498–546`)**: `RAPID_INTERVAL = 0.25s`, `RAPID_PIDS = 24`, `RAPID_SECONDS = 8ms` misses any payload completing in `<250 ms` or masked by spawning >24 short-lived child PIDs.

---

## 4. Bytecode Format Blind Spots

### 4.1 Systemic Pipeline Exclusion

In [`scanner.py:772–786`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/scanner.py#L772-L786):
- Only files starting with `\x7fELF` or `MZ` invoke `inspection.binary()`.
- All other files must pass `_scriptlike(path, data, mode)` (`scanner.py:661–668`), which checks `SCRIPT` extensions, `+x` mode, or text prefixes.
- Non-executable `.pyc`, `.wasm`, `.class`, `.jar`, `.luac`, `.ljbc` fail both gates and **immediately return `[]`**.
- Inside archives (`.jar`, `.pyz`, `.zip`), [`engine.c:259–260`](file:///home/self/Repo/Security/HearthAV%20Research%201/HearthAV/engine.c#L259-L260) aborts `inspect_layer()` whenever control bytes (`< 0x20` excluding `\t\r\n`) exceed `1 + length / 16` (6.25%), causing **all compiled bytecode members to be skipped silently**.

### 4.2 Per-Format Technical Breakdown

| Format | Magic / Container | Static Evasion Mechanism | Runtime Evasion Mechanism |
|---|---|---|---|
| **Python `.pyc` / `.pyz`** | 4-byte version magic (`.. \x0d\x0a`) + 12-byte header + `marshal` `PyCodeObject` (`\xe3`) | `.pyc` not in `SCRIPT`. Even if forced through `_script_rules()`, `marshal` separates `co_names` (`b"requests"`, `b"post"`, `b"os"`, `b"walk"`), breaking every regex (`requests.post`, `os.walk(`). `.pyz` with `#!/usr/bin/env python3` fails `archive_stores` (`PK\x03\x04` at offset 0). | `python3 evil.pyc` or `PYTHONPATH=... python3 -c "import evil"`. `behavior.py:developer_paths()` checks `sitecustomize.py` / `usercustomize.py` but **misses `sitecustomize.pyc` / `__pycache__/`**. |
| **WebAssembly (`.wasm`)** | `\x00asm\x01\x00\x00\x00` + LEB128 typed sections (Import/Code/Data) | Not in `SCRIPT`, not ELF/MZ -> 0% inspection. WASI imports (`wasi_snapshot_preview1`: `path_open`, `fd_write`, `sock_accept`) and binary instructions match zero text heuristics. | Executed by `wasmtime`/`wasmer` (not in `supported_reader`, `SHELLS`, or `INTERPRETER_NAME`) or `node`/`deno`/`bun`; JIT uses allowed anonymous `RW->RX` pages (`gate.bpf.c:195`). |
| **JVM `.class` / `.jar`** | `.class`: `\xca\xfe\xba\xbe` + Constant Pool; `.jar`: ZIP (`PK\x03\x04`) | `.class`/`.jar` not in `SCRIPT`. `archive_stores()` only checks for stolen credential filenames in ZIPs, never parses `MANIFEST.MF` or `.class` constant pools. `engine.c:inspect_layer()` skips `.class` due to >6.25% control bytes. Split `CONSTANT_Utf8` entries (`java/lang/Runtime`, `exec`) match zero regexes. | `java` is **excluded** from `gate.bpf.c` `supported_reader()`, `behavior.py:SHELLS`, and `sensor/sensor.c` `INTERPRETER_NAME` (`java -jar ~/Downloads/p.jar` executes unimpeded). |
| **Lua / LuaJIT (`.luac`, `.ljbc`, compiled `.lua`)** | Lua 5.x: `\x1bLua`; LuaJIT: `\x1bLJ\x01`/`\x02` | `.luac`/`.ljbc` not in `SCRIPT`. Even with `.lua` extension, binary bytecode separates constant strings (`os`, `execute`, `ffi`, `cdef`) without source syntax. LuaJIT FFI enables arbitrary native syscalls (`ffi.C.syscall`). | `lua` and `luajit` are **excluded** from `gate.bpf.c` `supported_reader()` and `sensor/sensor.c` `INTERPRETER_NAME`. |
| **eBPF ELF (`.bpf.o`)** | `\x7fELF`, `e_type=ET_REL(1)`, `e_machine=EM_BPF(247)` | Enters `inspection.binary()`, but `e_phnum==0` -> `wx_segment()==False`, eBPF bytecode entropy ~4.5–6.0 `< 7.2`, and zero userspace strings (`memfd_create`, `bpf_prog_load`, `sys_call_table`). Never inspects `e_machine==247`, `SEC("xdp"/"kprobe"/"lsm")` section names, or `BPF_CALL` helper IDs (`bpf_probe_write_user=36`, `bpf_override_return=58`). | Loaded via `bpftool` or custom loader; if type is `XDP`, `SCHED_CLS`, `SOCKET_FILTER`, `TRACEPOINT`, `CGROUP_*`, or `EXT`, `self.bpf.c:guard_request()` emits **zero alerts**. |

---

## 5. Falsifiable Hypotheses (H6–H10)

### H6 — Stripped Static ELF Structural & Inline-Syscall Capability Slicing
- **Hypothesis**: Combining bounded ELF structural anomaly scoring (`PT_DYNAMIC` absence / import starvation, `e_shoff == 0`, `PT_GNU_STACK(PF_X)`, `p_memsz/p_filesz` ratio) with linear backward register-window slicing around `syscall` (`0f 05`), `int 0x80` (`cd 80`), and ARM64 `svc #0` (`01 00 00 d4`) opcodes inside `PT_LOAD(PF_X)` recovers high-risk syscall capability vectors (`memfd_create`, `execveat`, `mprotect`, `ptrace`, `process_vm_writev`, `io_uring_setup`, `bpf`, `userfaultfd`, `socket`+`connect`) from stripped static binaries with zero symbol strings, raising static TPR from **0% to ≥92%** while keeping FPR **≤0.5%** on real-world Linux binaries at **<5 ms p95** latency.
- **Test Method**: Generate ≥50 benign synthetic stripped static ELF specimens across C (`-nostdlib -static -s`), Go (`-ldflags="-s -w"`), Rust (`strip=symbols`), Zig, and raw assembly covering varied register-loading idioms (`mov eax`, `mov rax`, `push/pop`, interleaved arg moves, `int 0x80`, `svc #0`). Evaluate alongside ≥500 real-world benign Linux ELFs from `/usr/bin` and `/usr/lib` (including static tools such as `busybox`, `ldconfig`, Go/Rust CLIs). Compare baseline `inspection.binary()` vs prototype slicer.
- **Target Metric**: TPR ≥ 92%, FPR ≤ 0.5%, p95 latency < 5 ms/file.

### H7 — Header-Agnostic Multi-Window Entropy Topology & Packer/Overlay Detection
- **Hypothesis**: Replacing `inspection.py:elf_packed_or_high_entropy()`'s monolithic 64 KiB `PT_LOAD(PF_X)` entropy check and self-defeating plaintext-string gate with a header-agnostic ELF structural packer detector — evaluating 4 KiB sliding-window entropy distributions (max, p90, and inter-segment entropy delta across **all** `PT_LOAD` segments and trailing ELF overlays), `p_memsz/p_filesz` virtual expansion ratios, wiped section tables (`e_shnum == 0`), and dynamic import-density starvation — detects wiped-UPX, custom XOR/LZMA/AES stubs, encrypted `.rodata`, and overlay payloads without requiring plaintext indicators, raising TPR from **~10% to ≥90%** with FPR **≤1.0%** on benign Linux system ELFs at **<8 ms p95**.
- **Test Method**: Construct a benign synthetic packer/crypter suite: UPX-packed ELFs with zeroed `UPX!`/`UPX0`/`UPX1` headers, clean `R+X`/`R+W` custom LZMA/AES/XOR stubs, `.rodata`-encrypted payloads, overlay-appended encrypted payloads, and 64 KiB NOP-padded entropy-diluted ELFs. Benchmark against ≥500 real-world benign Linux ELFs (including compressed-resource Go/Rust/Python/Electron binaries).
- **Target Metric**: TPR ≥ 90%, FPR ≤ 1.0%, p95 latency < 8 ms/file.

### H8 — Unified Multi-Format Bytecode Static Inspector (PYC, WASM, JVM, Lua/LuaJIT, eBPF ELF)
- **Hypothesis**: A magic-byte-dispatched, zero-execution bounded bytecode inspector — extracting `marshal` `co_names`/`co_consts` + call opcodes (PYC), WASI/host imports + data sections (WASM), Constant Pool `CONSTANT_Utf8`/`Methodref` tuples + `MANIFEST.MF` (JVM `.class`/`.jar`), constant tables + FFI markers (Lua/LuaJIT), and `EM_BPF (247)` section names + `BPF_CALL` helper IDs (`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`) (eBPF ELF) — mapped onto a unified abstract capability graph increases bytecode detection from **0% baseline TPR to ≥95% TPR** across all 5 formats with **≤0.5% FPR** on real-world benign bytecode, **<10 ms p95** latency, and **0 unhandled exceptions/crashes** under 10,000 fuzzed malformed inputs.
- **Test Method**: Build benign synthetic bytecode specimens across all 5 formats encoding credential-harvest+egress, recursive encryption, reverse-shell, LuaJIT FFI/WASI raw syscalls, and eBPF `xdp`/`kprobe`/`bpf_probe_write_user` behaviors. Evaluate against ≥1,000 real-world benign bytecode files (`/usr/lib/python3*/__pycache__/*.pyc`, system `.jar`/`.class`, `.wasm`, `.luac`, and benign `.bpf.o` including HearthAV's `plane.o`) plus a 10,000-sample mutation fuzz suite.
- **Target Metric**: TPR ≥ 95%, FPR ≤ 0.5%, p95 latency < 10 ms/file, fuzz crash/hang rate = 0%.

### H9 — Kernel Sensor ABI Normalization, Missing Primitives & Privileged Persistence Audit
- **Hypothesis**: Hardening `sensor.bpf.c`, `self.bpf.c`, and `sensor/policy.h` by (1) hooking ABI-independent kernel functions/LSM hooks (`security_file_mprotect`, `security_ptrace_access_check`, `fentry` wrappers or compat-aware syscall normalization) instead of x86-64-only `tp_btf/sys_enter` with `regs->cs == 0x33`, (2) adding telemetry for `userfaultfd`, `process_vm_readv`, `pidfd_getfd`, and `io_uring` SQE task-owner attribution, (3) auditing **all** non-daemon `BPF_PROG_LOAD` program types (`XDP`, `SCHED_CLS`, `SCHED_ACT`, `SOCKET_FILTER`, `TRACEPOINT`, `CGROUP_*`, `EXT`, `STRUCT_OPS`), and (4) extending `privileged_audit()` and `etc_class()`/`local_class()` to cover `UID < 1000` writes to `/etc/pam.d/`, `/etc/udev/rules.d/`, `system-generators`/`user-generators`, `/etc/ld.so.conf.d/`, and `/etc/cron.d/` increases kernel event capture across the 12 audited runtime evasion vectors from **~17% to 100%** while staying within BPF verifier instruction limits and keeping ringbuf drop rate **<0.1%** under 10,000 events/s load.
- **Test Method**: Extend `sensor/test_sensor.c` and `hearth-fusion` replay harnesses with deterministic traces for 32-bit/`int 0x80` syscalls, `userfaultfd`, `process_vm_readv`, `pidfd_getfd`, `io_uring` direct descriptors/SQPOLL, `XDP`/`TC`/`SOCKET_FILTER`/`TRACEPOINT` BPF loads, and root/user writes to `pam.d`, `udev`, and `systemd-generators`; verify BPF compilation/verifier pass and ringbuf throughput/drop metrics.
- **Target Metric**: 100% capture (12/12 runtime evasion vectors), BPF verifier pass, ringbuf drop rate < 0.1% at 10k events/s.

### H10 — Taint-Propagated Downloads Gate, Expanded Interpreter Map & Hardened Argument Parsing
- **Hypothesis**: (1) Propagating Downloads/quarantine taint via `BPF_MAP_TYPE_INODE_STORAGE` (or shared `origins` map lookup) inside `gate.bpf.c` so `mv`/`cp` out of Downloads cannot launder untrusted files and blocking pipe-stdin execution of tainted descriptors, (2) replacing the fixed 8-slot `readers[8]` array in `lsm/gate.h` with a BPF hash map (`(dev, ino) -> role`) covering all system script/bytecode/WASM runtimes (`awk`/`gawk`/`mawk`, `lua`/`luajit`, `java`, `wasmtime`, `deno`, `bun`, `busybox`, `tclsh`, `sed`) while closing `user-generators`, `.pam_environment`, `.xinitrc`/`.xprofile` in `lsm/policy.h`, and (3) replacing `behavior.py:process_rules()`'s 16-argument naive scanner with an option-aware POSIX/interpreter parser closes **≥95% of Downloads gate and argv-parsing bypasses** (up from ~20% baseline) with **0% false-positive breakage** across standard desktop workflows and existing HearthAV test suites.
- **Test Method**: Execute a 30-case red-team matrix (unlisted interpreters, `cat|python3`, `mv`+exec, `cp`+exec, `user-generators` writes, `.pam_environment` writes, `python3 -W ignore`, `bash -ic`, `python3 -uc`, 17-flag padding, anonymous `RW->RX` detection) against an extended `lsm/test_managed.c` harness and `behavior.py` unit suite, alongside regression runs of `test_observers.py`, `test_inspection.py`, and `test_unified.py`.
- **Target Metric**: ≥ 95% bypass closure (≥29/30 red-team cases blocked or alerted), 0% regression / FPR on benign workflow suite.

---

## 6. Prioritized Remediation Roadmap

1. **P0 (Immediate — Kernel & Policy Correctness)**:
   - Fix `lsm/policy.h:91,123` (`user-generators`, `.pam_environment`, `.xprofile`, `.xinitrc`, `.xsession*`).
   - Fix `sensor.bpf.c:602–635` IA32/compat/`int 0x80` bypass and add `userfaultfd`, `process_vm_readv`, `pidfd_getfd`, plus `privileged_audit()` on critical `/etc` persistence paths (`pam.d`, `udev`, `systemd`, `cron`, `ld.so.*`).
   - Fix `self.bpf.c:37–49` to audit **all** non-daemon `BPF_PROG_LOAD` types (`XDP`, `SCHED_CLS`, `SOCKET_FILTER`, `TRACEPOINT`, `CGROUP_*`, `EXT`, `STRUCT_OPS`).
2. **P1 (Next-Gen Static Engine — `HearthProbe`)**:
   - Remove the self-defeating plaintext-string requirement from `elf_packed_or_high_entropy()`; implement multi-window (4 KiB) all-segment + overlay entropy topology, import starvation, and `p_memsz/p_filesz` scoring.
   - Add bounded ELF inline-syscall register slicing (`syscall`, `int 0x80`, `svc #0`) and `PT_GNU_STACK(PF_X)` detection.
   - Add magic-byte-dispatched bytecode inspectors for PYC, WASM, JVM `.class`/`.jar`, Lua/LuaJIT, and `EM_BPF (247)` ELF objects feeding a unified capability graph (and remove the blanket 6.25% binary abort in `engine.c:inspect_layer()` for recognized bytecode headers).
3. **P2 (Enforcement & Behavioral Hardening)**:
   - Migrate `gate.bpf.c` `readers[8]` to a BPF hash map + `BPF_MAP_TYPE_INODE_STORAGE` taint propagation across `mv`/`cp`/pipe boundaries.
   - Upgrade `behavior.py:process_rules()` with full option-aware interpreter argument parsing, `sitecustomize.pyc` monitoring, and `io_uring` `fdinfo` / `TracerPid` inspection.
