# H8–H14 reserve custody

An independent reviewer froze 12 synthetic transfer families per card, each with one minimal twin. The [manifest](manifest.json) binds 84 families and 168 observations. Its SHA-256 is `e2381cffecf98ae4bd6091757fa65503b71d6212adc49d3d2baa190c73c1a498`. Retain the reviewer commit separately. The reserve remains outside Git and all payloads in an owner-only directory with separate observation and scoring files per card. Loss of those private files invalidates the reserve.

Run the public verification from the repository root.

```sh
python3 -I -B research/unified_threat_detection_v1/fixtures/sealed/verify_commitments.py
```

On a review branch without the discovery file, pipe `git show a8e23cb255c646200dc6d21363760551da14b2fe:research/unified_threat_detection_v1/fixtures/discovery/transfer-v1.jsonl` into the same command with `--discovery-stdin`. Only a custodian may additionally use `--private DIRECTORY` to check file ownership, modes, package digests, the family partition, twin deltas, observation uniqueness across families and blinded commitments. Each commitment covers a private random 256-bit card salt, one family with its scoring key, and both input views in sorted compact ASCII JSON. Inputs have independent random 128-bit handles and shuffled order. A candidate receives only a view's configuration and events.

The reviewer checked the public transfer rows, their visible projections and their shared single-program history at the pinned discovery revision. Private family identities group the underlying semantic event or derivation structures before transformations. Equal hidden-twin observations must serialize identically. These checks do not prove independence from future development data. Public verification authenticates the pinned commitments given a trusted reviewer revision. It cannot establish the semantics or continued custody of hidden data.

**Development overlap remains pending.** Before any unseen claim, separately freeze the supported transfer domain and author-visible families. Compare both bytes and canonical history identities, hold every derivative together, report excluded or unsupported cases separately, and commit candidate outputs before opening scoring keys. A shared host account provides procedural separation only. Use independent access control before a scored evaluation. This freeze grants no result on the proposed cards or field performance.
