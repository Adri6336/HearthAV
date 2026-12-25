# HearthAV Research Branch 4 — HearthShell: Escape-Proof Bash Command Deobfuscation, Natural-Language Interpretation, HearthProbe Scanning & Clipboard-Scrubbing GUI Sandbox

## Mission
Design, build, adversarially Red-Team vs Blue-Team test, and scientifically verify a zero-cloud, zero-execution, escape-proof Linux Bash Command Inspector (**HearthShell**) for the HearthAV desktop GUI—defending Linux users against adversaries from opportunistic **ClickFix / Pastejacking** attackers up to **nation-state APTs** without enterprise SOC or cloud LLM support.

## Safe On-Demand Stop Protocol
This long-running R&D program executes in checkpointed Red-Team vs Blue-Team scientific cycles.
- **To stop safely at any time**, create the sentinel file:
  ```bash
  touch "/home/self/Repo/Security/HearthAV Research 1/research_bash_inspector/STOP"
  ```
- Every cycle and workflow phase checks for `research_bash_inspector/STOP` before launching new work and checkpoints `STATE.json`, `LAB_NOTEBOOK.md`, code, corpora, and scorecards cleanly to disk.
- All Red-Team payloads are strictly inert synthetic specimens (zero weaponized malware, zero outbound network activity, zero untrusted host execution).

## Multi-Agent Organization Structure
1. **Architecture & Threat Intelligence Division**: Audits `HearthAV/desktop.py`, `HearthAV/hearthprobe*.py`, `hearth-scan-worker`, Linux X11/Wayland clipboards & clipboard managers, GTK3/Pango attack surface, and formalizes falsifiable hypotheses (`H1–H14`).
2. **Red Team (Adversarial Evasion, Visual Spoofing, Deobfuscation Bypass, Semantic Deception & Sandbox Escape)**: Crafts marker-free `Variant B` corpora, white-box bypasses, and live kernel-sandbox escape probes.
3. **Blue Team (Systems, Compiler/Parser, Symbolic Evaluator, NLP/IR Translator, Probe Bridge, C11 Landlock+Seccomp Sandbox & GTK3/Clipboard Engineers)**: Builds compiled C11 + pure Python stdlib + GTK3 defense-in-depth components.
4. **Scientific Verification, Fuzzing & Benchmarking Lab**: Independent `dev_A` / `dev_B` / `blind_B` evaluation, baseline lift vs `HearthAV 4.1` raw `HearthProbe` and `ShellCheck`-class linters, Clopper-Pearson 95% bounds, ASan/UBSan C11 fuzzing, and upstream non-regression verification.

## Research Pillars & Hypotheses
- **Pillar A (`H1`, `H2`)**: Pastejacking / Terminal-Visual De-Spoofing & Zero-Execution C11/Python Bash Lexer + AST Parser
- **Pillar B (`H3`, `H4`)**: Bounded Abstract Symbolic Bash Deobfuscator & Recursive Multi-Layer Unwrapper
- **Pillar C (`H5`, `H6`)**: Offline Deterministic Natural-Language Semantic Translator & Anti-Deception Engine
- **Pillar D (`H7`, `H8`)**: Multi-View `HearthProbe` + `hearth-scan-worker` (Rust Landlock+seccomp) Deep Scan Bridge
- **Pillar E (`H9`, `H10`)**: Escape-Proof C11 Landlock+Seccomp+Namespace GUI Sandbox, Atomic Clipboard Auto-Clear & Anti-Accident-Paste Protocol
- **Pillar F (`H11`, `H12`)**: Unified End-to-End APT Copy-Paste Wargame & Cross-Pillar Seam Hardening
- **Pillar G (`H13`, `H14`)**: 500k+ ASan/UBSan C11 Fuzzing, Live Kernel Sandbox Escape Verification, Headless GTK3 Verification & `HearthAV` Integration Plan
