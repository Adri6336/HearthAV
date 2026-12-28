# HearthAV Case Studies

Redacted real-world false-positive and detection-quality case studies collected for future rule tuning, precision engineering, and regression testing.

> **Privacy & Redaction Policy:** All documents in this directory are strictly sanitized for a public repository. Usernames, hostnames, personal filenames, document titles, file hashes of user documents, IP addresses, and machine-specific identifiers are removed or replaced with placeholders (`<user>`, `<redacted-document>.pdf`, `<pid>`).

## Index

| Case Study | Date | Subsystems | Rules Covered |
|---|---|---|---|
| [fp-2026-12-installer-immune-pdf.md](fp-2026-12-installer-immune-pdf.md) | 2026-12 | Unified Sensor, HearthMem / HearthImmune, HearthProbe | `sensor.persistence_write`, `mem.ai_apt_fileless_agent` / `immune.ml_frozen`, `probe.decode_exec` (`ACG_OBFUSCATED_EXEC`) |
