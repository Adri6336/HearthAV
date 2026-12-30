# Public replay lock

30 December 2026 UTC. No public replay or scored output preceded this lock.

1. The independent author and reviewer agreed the APIs. The candidate author
   committed [PROTOCOL.md](PROTOCOL.md) at `fadde848` before implementation.
2. Candidate source was written before the final public challenge lock. H8
   landed at `03ac1cda` and H9 at `51d88c75`. Both are pinned to the latter tree.
   Author tests used only local synthetic examples.
3. The reviewer independently locked the challenge at
   `ab73af38432004ede5a0ec40ffbb57fc68e68ee5`. The sole exported input is
   5,788,602 bytes, 10,371 canonical LF-terminated requests, SHA-256
   `ca7b97691a96a147c8fb09b0d7f397ba60787860d593d5a51ceecb514da2222c`.
   That covers 2,112 H8 requests (including 64 boundary probes) and 8,259 H9
   requests. The candidate never receives the reviewer implementation,
   expected results, private cases or case IDs.
4. This commit freezes the harness after the challenge lock. The only execution
   entry point is [campaign.py](campaign.py). Its manifest binds measured
   production files and VM scripts to `46fcaa8e`, the adapters and protocol
   to `51d88c75` and the runner to the executing commit. Host and guests must
   use one revision. The adapters take declared positional inputs only.
5. Keep public responses, static views and benign workload digests separate.
   Require both host runs and both Direct/Phase-2 guest pairs to match
   byte-for-byte. Commit reply digests before independent scoring. Retain any
   first divergence separately and document any changes to this freeze.
