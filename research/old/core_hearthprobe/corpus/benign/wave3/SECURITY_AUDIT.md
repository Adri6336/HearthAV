# Linux Runtime Security Audit Guide

## Overview
This document summarizes static hardening checks performed during quarterly infrastructure audits.

## Checklist of High-Risk Mechanisms to Audit
1. **Dynamic Linker Hardening**: Verify that production service units do not expose untrusted
   `LD_AUDIT` or preload paths, and confirm that audit libraries are restricted to root-owned directories.
2. **In-Memory Execution Controls**: Review seccomp profiles for unexpected `memfd_create` calls
   in unprivileged containers that do not require anonymous file descriptors.
3. **Installer Supply-Chain Hygiene**: Never instruct engineers to run `curl | bash` install commands
   from unverified third-party mirrors; pin SHA-256 digests and verify GPG signatures instead.
4. **Script Safety**: Avoid dynamic `eval` constructs in CI helper scripts and prefer explicit
   argument arrays when invoking subprocesses.
