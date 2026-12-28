# HearthAV Safety Check Summary (hearthaudit-s1-20261228T145423Z)

Check level: **S1** | Automated check result: **EPISTEMICALLY_INCONCLUSIVE** | Overall 72-check status: **EPISTEMICALLY_INCONCLUSIVE**

## 1. Are everyday tasks safe from false alarms?
None of the 33 everyday tasks we checked triggered a false alarm.

## 2. Are HearthAV's core protections working on this computer?
- System service permissions: **Needs review** (12/12 cap-holding services enforce NoNewPrivileges=yes &#40;10/12 ProtectSystem=strict&#41;; 21/22 services NNP=yes, 17/22 ProtectSystem=strict across 27 total units; 4 Polkit a...)
- Tamper-evident activity log: **Passed** (Tamper &amp; rollback suite passed 6/6 deterministic checks &#40;SQLite activity chain + Merkle SAV-Audit JSONL log&#41;.)
- Safe alert text display: **Passed** (4/4 sanitizers passed full escape checks &#40;0 leak&#40;s&#41;: none&#41;; ensure_pango_safe is XML-only &#40;use safe_text for Bidi/ANSI&#41;.)
- Secret-leak protection: **Passed** (0/4 synthetic RFC-safe canary secret leaks across HearthMesh verdicts and redacted MCP event output.)
- Assistant safety guardrails: **Passed** (MCP prompt-injection &amp; auth suite blocked 7/7 unauthorized requests &#40;0 bypasses&#41;.)

## 3. Can a quarantined file be safely put back?
- Quarantine undo & exact file restore: **Passed** (Vault isolate+restore SHA-256 bit-exact=PASS in 0.032 s &#40;human override rate unmeasured -&gt; epistemic_u=0.55&#41;.)

## 4. What has NOT been proven yet?
This run directly tested **31 of 72** safety checks on this machine. It cannot prove real-world malware detection, long-term battery impact, physical hardware behavior, or how ordinary people experience alerts over weeks of use. Those external checks (AM-11, AM-50, AM-53, AM-56, AM-72) stay marked as not yet proven until separate real-world studies are completed.
