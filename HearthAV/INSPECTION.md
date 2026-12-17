# File, process and rapid-change inspection

**These are review signals.** A heuristic can identify a concerning combination even when ClamAV has no signature for a file. A finding does not establish intent or prove that code ran, that credentials were transferred, or that a file was encrypted. No score or combination in these modules authorizes a quarantine, process pause or system change. The optional execution policy has its own rules.

## Why these checks

- [Microsoft’s December 2026 Linux investigation](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) described rapid activity involving shells, application servers and credentials. HearthAV prioritizes newly observed, higher-risk launches for descriptor and mapping checks. It cannot identify AI authorship.
- [Microsoft’s December 2026 update-channel incident](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) involved an evolving series of scripts and credential theft. That report concerned Windows. It informed the decision to cross-check behaviors on Linux instead of relying on specific filenames. [MITRE ATT&CK T1555.003](https://attack.mitre.org/techniques/T1555/003/) describes the separate risk to browser credentials.
- [MITRE ATT&CK T1027](https://attack.mitre.org/techniques/T1027/) describes padding, encoded text and obfuscation. Additional views of script text make some combinations visible to the same rules. [T1486](https://attack.mitre.org/techniques/T1486/) motivated the shorter observation window for document changes.

These reports informed design choices. The campaigns were never replayed for these tests.

## Static checks

[scanner.py](scanner.py) passes bytes from a pinned regular file to [inspection.py](inspection.py). The offline worker can use the same static checks without opening a path supplied by a target. The scanner never asks an interpreter to run the input. It never follows URLs or opens paths found in that content.

| Input | Content examined by the static rules |
| --- | --- |
| Script, interpreter startup file or recognized launcher | All bytes up to 4 MiB. For larger files, eight spaced 512 KiB windows including the head and tail. |
| ELF or MZ binary | All bytes up to 8 MiB. For larger files, eight spaced 1 MiB windows including the head and tail. |
| Other files | First 512 KiB for identification and filename checks. |
| Any file over 256 MiB | Only static sampling. No ClamAV result or automatic action. |

Even alignment can add one byte to the final window. Windows are separated with newlines. A signature may span an old 512 KiB boundary in the contiguous sample. A gap between windows can still hide it. Sampled scripts and binaries get an explicit coverage limit. Under the desktop monitor, a file outlier can also receive a 512 KiB midpoint check for a sampled script, or an extra tail check for other non-binary files when deep review is enabled. A complete engine scan can still have different coverage from these additional checks.

- **Script signals** include remote content with dynamic execution, multiple credential sources with archiving, and existing combinations such as decoding plus execution. Text views can join adjacent quoted strings, remove line continuations and selected invisible marks, and resolve common printable byte escapes. Each regular expression substitution pass for these transforms has an 8,192 replacement ceiling. A second pass contributes a separate `script.obscured` finding only when it adds evidence. UTF-16 with a byte order mark is supported for script candidates.
- **Encoded literals** receive up to three layers of Base64 or hexadecimal decoding. All branches share one budget. At most 12 candidates of 24 to 65,536 bytes are tried. Up to 128 KiB of decoded material in total can be reviewed. Most bytes must be printable text. A successful decode by itself is insufficient for an alert. There is no recursive unpacking, script emulation or language-specific interpretation. A normalized view may combine strings that the language would leave separate.
- **Embedded content** on ClamAV 1.5 uses a [scan-layer callback](https://github.com/Cisco-Talos/clamav/blob/clamav-1.5.1/libclamav/clamav.h) in the isolated worker. It samples up to 64 KiB per nested layer, 64 layers and 1 MiB total. Two fixed rules check the same text sample for credential references with transfer functions, or recursive search with encryption and deletion. A sample containing NUL bytes is skipped. The callback returns control to ClamAV even on a review or a limit. A ClamAV finding or error takes precedence, followed by a review, then a limit for unreadable layers or exhausted aggregate budgets. These are selected signals on layers [ClamAV processes](https://docs.clamav.net/manual/Development/libclamav.html). This does not apply every Python rule to every file inside a container. The 1.4 portable worker lacks this callback. Disabling the 1.5 library clean cache prevents lost reviews on repeated inputs and can slow repeat scans.
- **Binary signals** include references to multiple families of sensitive stores plus transfer libraries or upload markers. The [ELF program table](https://man7.org/linux/man-pages/man5/elf.5.html) check inspects at most 256 entries within the first 512 KiB, supporting both byte orders and 32- and 64-bit layouts. A writable executable load segment needs an additional runtime loading indicator. Neither compiler choice nor high entropy alone is evidence. These checks can miss stripped or encrypted content. Installers, browsers, bundled dependencies and developer tools can trigger false positives.
- **Evidence** records the rule and a file digest when available. A detected mutation or failed digest prevents binding a response to the file. A decoded literal is never copied into a finding. Different indicators in a large file can come from unrelated parts.

## Process and connection checks

With process watching enabled, [behavior.py](behavior.py) considers the first 32 KiB of command-line data for selected interpreters and transfer clients. Review findings can include scripts launched directly from Downloads, upload options accompanied by credential filenames, or combinations visible in inline commands. Raw arguments are absent from findings. Existing decision fingerprints can bind selected launches to a digest of the executable metadata and arguments.

With process monitoring and deep review enabled outside economy mode, a [rapid pass](BEHAVIOR-RESEARCH.md#looking-for-short-lived-launches) checks recent PID allocations between ordinary samples. A [live static warning](FAST-DETECTION.md) can prompt one extra full process pass every ten seconds, even while the main scanner is busy. Hints coalesce. A file warning alone never identifies the writer.

With process and mapping inspection both enabled, each batch reserves up to half its slots for newly seen higher-risk launches and [time-limited follow-ups](BEHAVIOR-RESEARCH.md). A credential descriptor or unusual executable mapping can prompt a second look for a verified remote TCP socket on the same process within 30 seconds. At least half the slots rotate normally. This still relies on snapshots. Processes that exit between observations can escape detection entirely.

The monitor inspects up to 48 [file descriptor links](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html) per sampled process, rotating through up to 1,024 entries and retaining standard input and output where present. For candidates such as a newly downloaded executable with sockets, it reads up to 512 KiB each from the kernel’s [IPv4 and IPv6 TCP tables](https://docs.kernel.org/networking/proc_net_tcp.html) once per batch. Only same-UID sockets in established or connecting states with a non-loopback, non-unspecified remote address qualify. It checks socket inode continuity and process identity before reporting. An interpreter using the same remote socket for standard input and output is a distinct signal. Another signal covers an unusual launch, interpreter or transfer tool holding a credential-related descriptor and remote TCP socket together.

No remote address, port, socket ID or credential path is stored in the alert or profile. Connections are observed passively. There are no DNS lookups, packet captures or new network connections. Incoming connections also appear in these tables. Timing, inode reuse, separate network namespaces, access controls, UDP traffic, DNS, encrypted content and descriptors outside the sample all limit interpretation.

The status file’s `mappings` counts include `tcp_checks` for candidate batches, `tcp_partial` for truncated or inaccessible tables, `fd_partial` for descriptor sampling gaps and `tcp_correlated` for eligible observations. The last count can include repeated observations of one process. Review alerts are deduplicated by process identity and rule. Zero checks can simply mean no candidate was sampled. Additional counts track `followups`, `credential_then_tcp` and `mapping_then_tcp`.

## Rapid changes

In monitored directories, two early signals supplement the configurable 10-second document threshold. Four distinct document names gaining the same additional, non-routine extension in two seconds can trigger a review. Eight distinct removals or moves involving at least two document types in two seconds can also trigger one. These checks retain up to 128 recent paths and rate-limit each early signal for 60 seconds. [Inotify events](https://man7.org/linux/man-pages/man7/inotify.7.html) are advisory and can coalesce. A new double extension can look like a rename. Sync, archiving and normal cleanup can resemble ransomware.

Inotify does not reliably identify the writer, so the burst detector never signals a process. Changes can have occurred by the time a warning appears. Preserve offline or versioned backups and check recovery regularly.

## Validation and cost

Run `/usr/bin/python3 -IB test_inspection.py` from this directory. The 24 tests use inert byte fixtures, mocked engine verdicts, synthetic descriptor records and temporary files. They cover bounds, visibility beyond 512 KiB, file replacement, language projections, ELF layouts, credential correlations, IPv4 and IPv6 filtering, process identity, burst timing and benign controls. A separate deterministic smoke test exercised 8,192 synthetic byte inputs of lengths 0 to 2,047 with four file classifications without a scanner exception.

A local Python 3.10 microbenchmark on 16 December 2026 measured median process CPU time over five batches calling `inspect_static` with an already-open, cached fixture. Repeated harmless JavaScript declarations took about 0.21 ms for 4 KiB, 23 ms for 512 KiB and 193 ms for 4 MiB. An 8 MiB synthetic ELF-like input took about 38 ms. Parsing 100 synthetic TCP rows took about 0.37 ms. These figures exclude the ClamAV worker, file traversal, disk latency, hashing and user interface. They cannot predict battery life, real-world false positives or effectiveness against unknown malware.

## Browser files

With browser_watch enabled, [browser.py](browser.py) checks selected Chromium, Chrome, Brave, Edge, Vivaldi and Firefox locations including some Flatpak and Snap paths. It inspects extension manifests, JavaScript, WebAssembly and XPI packages and observes [native messaging registrations](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging). It does not read the browser's history, cookies, saved logins or page contents for this feature.

A manifest combining broad site coverage and sensitive [extension permissions](https://developer.chrome.com/docs/extensions/develop/concepts/declare-permissions) requests review. Ordinary extensions sometimes need this combination. The scanner looks for declared access. It cannot determine whether a user granted it or whether an extension misused it. Changes to extension code or a native host registration can also trigger a review. Firefox packages go to the file scanner. The manifest rule applies only to loose JSON files.

The first pass establishes a reference and submits eligible files to the scanner. Subsequent passes begin about one minute after completion, or five minutes on economy mode. A checkpoint stores hashed path and metadata identities. It cannot authenticate past observations against a compromised account. Checks cover up to 30,000 entries and 4,096 eligible files, extension depth ten and 256 KiB per parsed manifest. Custom profile paths, absent or inaccessible files, unpackaged code, short-lived activity and extensions outside this scope can be missed.
