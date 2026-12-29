# HearthFleet v1 · When may a Linux service count as protected?

**Scientific research report and proposal for headless HearthAV and multi-endpoint management**

| | |
|---|---|
| Program | Pre-implementation feasibility study · `research/proposals/hearthfleet_v1/` |
| Date | 29 December 2026 UTC |
| Baseline | HearthAV `4.1.0~rc2~dev6.4.5` at `4128dcd02e970e4bf35655395ef1f08a0d5b3b58` |
| Evidence | Direct calls to existing Python validators, source inspection, finite enumeration, exact sampling calculations and a discrete queue model |
| Status | Proposed. No server edition, remote operator service, KVM result or field deployment is claimed. |
| Companion studies | [Literature review](LITERATURE_REVIEW.md) · [Live source audit](HEARTHAV_CAPABILITY_AUDIT.md) · [Study protocol](STUDY_PROTOCOL.md) · [Hypothesis ledger](hypotheses.json) · [Experiments](experiments/) · [Raw reports](reports/) |

## 1. Abstract

A Linux upload service has restarted, its scanner has stopped consuming files and its management client still sends a heartbeat. What should the administrator see? The answer determines what HearthAV should build first.

We propose a machine enrollment model in which each protected service has explicit, testable obligations. The endpoint measures local progress through completed checks. The fleet manager preserves an independent list of expected services, marks old observations unknown and pauses deployment when evidence is insufficient. The first useful product is a headless scanner that can demonstrate coverage of one service without an interactive account. Central reporting can then use the same evidence as a local operator.

Three results guide the design. First, direct calls to current validators exclude service-only rosters, even when the service UID falls in the desktop range. Second, in a hypothetical fleet of 10,000 machines with a defect affecting every member of a 20-machine class, a uniform random sample of 100 has only an **18.23%** chance of including a failure. Reserving two places for that class solves this particular sampling problem at a cost elsewhere. Third, a rigid queue partition can discard critical records while other capacity sits idle. These results identify useful tests and eliminate two simple deployment rules. They do not estimate field prevalence, malware recall or production overhead.

**Recommendation.** Fund the local service profile, coverage reporting and a read-only fleet pilot first. Require independent recovery and availability evidence before allowing remote policy activation. Defer fleet-wide containment and automated incident correlation until the underlying evidence has been evaluated.

## 2. Research questions and ethical constraints

1. **Scope.** Can the system protect a service on a host without a desktop account while preserving the existing desktop contract?
2. **Evidence.** How much protection can an operator substantiate when workloads restart, messages arrive late or a site disconnects?
3. **Change safety.** How should a fleet test a release when workloads differ and some failures affect reporting itself?
4. **Utility.** What evidence must leave an endpoint to support a useful decision without exporting private files or overwhelming analysts?

An endpoint monitor can cause harm by interrupting a service, concealing uncertainty, collecting personal data or giving one administrator excessive authority. The first profile observes an explicitly assigned intake directory. Database files, backups, user homes, container storage and unrelated mounts remain outside that assignment. Enforcement, quarantine and remote actions require independent authorization and evaluation. No customer evidence is needed for the exploratory studies.

The [review](LITERATURE_REVIEW.md) synthesizes 32 research works and nine technical references. Three observations motivate the design. [Huang et al.](https://www.usenix.org/conference/osdi18/presentation/huang) showed that a requester can observe failures missed by a component’s own checks. [Gandhi et al.](https://www.usenix.org/conference/usenixsecurity23/presentation/gandhi) distinguished event coverage from log availability. [Tang et al.](https://sigops.org/s/conferences/sosp/2015/current/2015-Monterey/printable/008-tang.pdf) describe both a useful small canary and a failure requiring larger-scale load. Together these suggest a testable design in which an operator verifies the work completed, the evidence retained and the consequences of the change separately.

## 3. Present capability and the first design decision

The [source audit, C1–C14](HEARTHAV_CAPABILITY_AUDIT.md) establishes that HearthAV can already run services at boot. It has a typed network policy, an independent integrity guard, local activity history, signed release transitions, a dedicated feed fetcher and timed firewall trials. Its `server` profile selects network behavior. Current managed enrollment instead asks whether the reviewed desktop accounts, packages, kernel protections and firewall satisfy a local admission policy.

### E1 · Does account enrollment describe a server?

We supplied eight fictitious account inventories and three directory choices to the unchanged Python validators. [E1 source](experiments/exp1_endpoint_contracts.py) · [Raw results](reports/exp1_results.json)

| Input | Result |
|---|---|
| Root and a service with login disabled, UID 234 or 2100 | Both rosters rejected |
| Same service, UID 234, with interactive UID 1000 added | Only UID 1000 selected |
| 64 versus 65 interactive accounts | 64 accepted, 65 rejected |
| Gate for UID 1000 under its ordinary home versus `/srv/uploads` | Home accepted, service directory rejected |

The mixed case is the most important. Roster validation can succeed without selecting the service an operator cares about. This result concerns the account roster. Some host observations already exist separately in the [Rust daemon](../../../HearthAV/core/bins/hearthd/src/service.rs#L1884). The 31 existing managed-mode tests also passed. A new machine subject should coexist with the established desktop checks.

We considered three designs. A synthetic desktop user preserves the old interface but misstates the protected subject. A separate server scanner could express service semantics but would duplicate existing scanning and confinement work. We propose a **shared local engine with separate machine and desktop enrollment**, plus optional fleet transport. An organization can deploy the machine edition without a central service and can enroll existing desktops for reporting independently.

## 4. Proposed architecture

```mermaid
flowchart TB
    subgraph Local["Endpoint"]
        S["Approved service and intake root"] --> W["Confined read-only scanner"]
        W --> H["Local coverage and independent checks"]
        H --> L["Local status and bounded event queue"]
        L --> F["Unprivileged fleet client"]
        F -->|"Staged signed assignments only"| V["Local verifier and trial supervisor"]
        V -->|"Approved state"| W
    end
    subgraph Remote["Optional organization services"]
        I["Expected device and workload inventory"] --> M["Fleet manager"]
        R["Separately approved artifacts and policies"] --> M
        M --> O["Operator review and audit"]
        M --> E["Security event collector"]
    end
    F -->|"Outbound authenticated session"| M
    M -.->|"Reply on that session"| F
    P["Independent service probe"] --> M
```

*Figure 1. Proposed authority and evidence paths. The dashed arrow is a response to an endpoint request. The proposed C1 pilot would exercise only local components.*

### 4.1 Workload identity and local administration

Give each installation a unique identity after imaging. Assign a stable workload ID to an administrator-approved unit and input scope. Resolve the current instance using boot identity, systemd invocation, cgroup membership, mount context and locally checked object identity. Retain sensitive paths and object details locally. Never transfer credit from an earlier instance solely because the same UID, PID or unit name reappears.

At startup, enumerate already running services and reconcile them with policy. Record intervals before observation as unknown. Explicitly state whether descendants and nested mounts are included. Test file intake, execution checking and recursive observation separately. [Linux fanotify semantics](https://www.man7.org/linux/man-pages/man7/fanotify.7.html) make recursive coverage a separate obligation. [Lim et al.](https://tfjmp.org/publications/2021-socc.pdf) provide a precedent for hierarchical monitoring, with kernel assumptions that require independent verification here.

Ship a headless package with noninteractive install, upgrade, recovery and removal. Keep it independent of a logged-in session, graphical libraries and audio. Use a dedicated unprivileged worker with read access limited to the approved root and machine-owned private state. Preserve the independent guard, confined readers and descriptor-based file checks. Set explicit resource limits. Test first with an immutable image and an idempotent configuration-management deployment. The desktop may present the same status without becoming a dependency.

### 4.2 Evidence at the endpoint

Represent an obligation as a workload, operation, required mode and freshness deadline. Examples include completing an intake check, holding a required kernel attachment and verifying definition freshness. A confirmed observation-only requirement never satisfies an enforcement requirement.

| Proposed machine status field | Meaning |
|---|---|
| Device, workload, inventory revision and instance | Which expected subject was observed |
| Required mode, actual mode and reason | Which contract was requested and which checks are effective |
| Desired, staged and committed revisions | Which transition has actually finished |
| Check time, last successful operation and evidence deadline | How recently the work completed |
| Counts of unchecked items, source losses, export refusals and oldest queued age | Where evidence became incomplete |
| Last controller contact and receipt cursor | Whether remote evidence is current |

For a proposed `hearth-ctl health --json` interface, use stable typed fields and separate local protection, report delivery and administrative state. During a partition a server might show “Upload scanning verified locally at 09:10. Fleet receipt pending.” After the deadline the controller should show “Current upload coverage unknown. Last confirmation 09:10.” Neither view warrants disabling local protection.

### 4.3 Authority, updates and continuity

The optional client initiates mutually authenticated sessions using an individually revocable device credential. Bind enrollment to an approved group and single-use invitation. Rotate credentials, detect cloned identities and record decommissioning independently of last contact. Separate human single sign-on, multi-factor authentication and roles from machine authority, consistent with [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final). Keep the privileged local control socket private. The client may retrieve bounded data and submit it for verification. It receives no shell, arbitrary path selection, signing authority or administrative command relay.

Use signed organization defaults, role-specific assignments and time-limited exceptions. Make mandatory settings explicit. Reject conflicting assignments of equal precedence, preserve the committed version and expose the conflict. A device reports the effective digest and any unmet prerequisites. Software, definition updates, network feeds and policy can move at different speeds within an approved compatibility matrix. Following [Uptane](https://uptane.org/papers/kuppusamy_IEEEVT_2018.pdf) and [TUF](https://theupdateframework.io/docs/security/), separate who selects a target from who approves the artifact and who may authorize emergency rollback.

A compromised assignment service could still withhold updates or choose a harmful combination from its permitted set. Bound target groups and concurrent exposure locally where possible. Keep independent approval records and recovery credentials. Never treat a device certificate as proof of healthy execution. A compromised kernel could falsify in-guest evidence, an explicit limit discussed by [Zhang et al.](https://www.usenix.org/conference/usenixsecurity26/presentation/zhang-renpeng).

### 4.4 State transitions during failure

| Event | Endpoint action | Controller action |
|---|---|---|
| Candidate arrives | Verify scope, approval, compatibility, freshness and free space. Stage without activation. | Show staged, awaiting trial. |
| Trial starts | Keep prior committed state recoverable. Probe a new management connection and a workload transaction under a local deadline. | Compare to a matched control and hold later groups. |
| Trial fails or the required confirmation is absent | Revert the uncommitted trial using local state. Record the outcome durably. | Require a fresh reconciled state before proceeding. |
| Commit succeeds and its reply is lost | Retain the committed revision and replay its receipt idempotently. | Query state before retrying. Silence leaves the outcome unknown. |
| Manager is unavailable | Continue authorized local operation within validity. Queue bounded evidence. Reject new unverified changes. | Expire dashboard freshness and halt promotion. |
| Authorization expires | Follow the preapproved profile-specific expiry and recovery rules. Do not silently extend a release. | Escalate before expiry. Require independent renewal or recovery. |

The existing [managed watchdog](../../../HearthAV/src/unified_core/managed.py#L499) rechecks expiry. Preserve its semantics. For a new observation profile, distinguish the expiry of a fleet assignment from the validity of the local baseline. A locally authorized baseline may continue while remote changes are suspended. A strict installation must follow its signed admission policy even during disconnection. A committed downgrade retains [separate emergency authorization](../../../HearthAV/src/audit_policy/generation.py#L207). Before any network-enforcing trial, verify both a fresh connection on the actual management route and an out-of-band recovery path.

## 5. Quantitative findings and design trade-offs

### E2 · What fraction of a disconnected fleet is protected?

Freeze an inventory of `N > 0` required obligations for a particular time window. Count `G` confirmed, `B` confirmed unmet and `U` unknown, so `N = G + B + U`. Assuming the observed classifications and inventory are correct, the fraction meeting requirements lies in

**[G / N, (G + U) / N].**

Each unknown can either meet or fail its obligation. Assigning all unknowns to either extreme attains both bounds. This finite-population argument follows the logic of [partial identification with missing outcomes](https://www.sciencedirect.com/science/article/pii/S030440760500062X). These are logical bounds, with no confidence level. If 97 of 100 obligations report success and three are silent, the supported range is 97–100%, even though every respondent reports success. An empty inventory is an error. A critical unknown blocks promotion regardless of the overall fraction.

[E2](experiments/exp2_coverage.py) enumerated six possibilities per obligation. A fresh report is truthful, a report can be absent for either true state, or a previous good report can be stale for either true state. With six obligations there are 46,656 patterns, including 729 where all requirements are actually met.

| Rule for issuing an all-clear | Incorrect all-clears | Correct all-clears out of 729 |
|---|---:|---:|
| Accept all available last reports, including stale ones | 14,833 | 728 |
| Require success among fresh respondents only | 10,864 | 665 |
| Require fresh success for every expected obligation | 0 | 1 |

[Complete results](reports/exp2_results.json). The first two rules require at least one response. These counts measure logical possibilities. The model gives no frequency distribution for them and excludes stale negative reports. The strict rule withholds confirmation in 728 actually good patterns. This is a significant usability cost. Preserve partial status and reason codes instead of collapsing every unknown into an outage.

A second counterexample deliberately supplies a false fresh success for one unmet obligation. Even the strict rule issues an incorrect all-clear. Hence the need for independent progress probes and explicit trust assumptions. Unknown time and missed confirmations must be measured alongside false assurance. Retiring a device requires an authenticated inventory change. Letting a silent device age out of the denominator would defeat the design.

### E3 · What does a 1% canary tell us?

Consider a hypothetical fleet partitioned into three compatibility classes of 9,800, 180 and 20 machines. Select 100 distinct machines. The calculations below assume a fixed set of affected machines, sampling without replacement within the specified frame, and initially perfect observation. With `K` affected machines in a population of `N`, a uniform sample of `m` observes at least one affected machine with probability

**1 − C(N − K, m) / C(N, m)**, where `C` is the binomial coefficient.

For independent samples inside each class, multiply the per-class miss probabilities before taking the complement. [E3](experiments/exp3_canaries.py) uses exact rational arithmetic before rounding. [Full table](reports/exp3_results.json)

| Affected machines by class | Uniform sample | Allocate 96 / 2 / 2 | Allocate 80 / 10 / 10 |
|---|---:|---:|---:|
| 0 / 0 / 20 | 18.23% | 100.00% | 100.00% |
| 0 / 0 / 5 | 4.90% | 44.74% | 98.37% |
| 0 / 18 / 0 | 16.56% | 19.05% | 66.12% |
| 100 / 0 / 0 | 63.58% | 62.82% | 56.13% |
| 98 / 2 / 1 | 63.95% | 66.62% | 80.11% |

*Table 1. Probability of at least one signal under the stipulated defect distribution. A 100% cell means the sample necessarily contains an affected machine under the stated assumptions.*

The 96/2/2 design sacrifices 0.76 percentage points on the common-only case to include the smallest class. The 80/10/10 design exposes half of that small class at once, which could violate an availability budget. Neither should become a global default. Choose compatibility classes before sampling, reserve only feasible representation and enforce a separate maximum number of disrupted replicas per service and site. If no safe sample exists, use a representative isolated replica or defer that class.

**Imperfect observation.** Conditional on `j` selected affected machines, assume each independently produces an observable signal with probability `q`. Average `(1 − q)^j` over the hypergeometric draw to obtain the miss probability. A common blind interval of probability `b` multiplies the remaining signal probability by `1 − b`. With `q = 0.8` and `b = 0.1`, the signal probability for the 96/2/2 design drops to **86.4%** for the entire rare class and **32.97%** for its five-machine subset. The parameters are sensitivity scenarios. Shared blindness caps useful detection even with a larger canary. Treat missing telemetry as a reason to hold.

**A separate planning calculation.** With zero failures in `n` independent, fully observed trials at one fixed failure probability, the one-sided 95% exact upper limit is `1 − 0.05^(1/n)`. At 100 trials that is 2.95%. To place it at or below 0.1% takes 2,995 zero-failure trials. This [exact binomial calculation](https://www.itl.nist.gov/div898/software/dataplot/refman2/auxillar/exacbino.htm) does not apply directly to Table 1, correlated hosts or repeated messages from the same machine. Report effects by image and failure domain. Require separate trials under realistic load.

### E4 · Can a queue protect important evidence during an outage?

[E4](experiments/exp4_delivery.py) compares a shared first-in-first-out queue, a hard 900/100 split and a shared queue with bulk limited to 900. Total capacity is 1,000 fixed-size records. The last design permits critical records to use all free space. It never evicts accepted records. The model crosses two traffic mixes, four outage durations, three policies and two admission orders. The [48 traces](reports/exp4_results.json) account for all records generated during each outage and the following 100 connected ticks.

Each tick admits records before sending. The receiver allows 120 attempts per connected tick for 100 ticks after the outage. Every eleventh sequence per source loses its first acknowledgment, so a duplicate consumes another attempt. A receiver set removes repeated logical effects. Split queues serve the oldest accepted record, breaking timestamp ties in favor of bulk. The shared queue preserves admission order. These are record slots and artificial ticks, with no implied disk or network speed.

| Bulk + critical per tick | Offline ticks | Shared | Fixed split | Bulk capped |
|---|---:|---:|---:|---:|
| 90 + 2 | 30 | 1,810 / 42 | 1,890 / 0 | 1,890 / 0 |
| 90 + 2 | 60 | 4,510 / 102 | 4,590 / 22 | 4,590 / 22 |
| 60 + 20 | 10 | 0 / 0 | 0 / 160 | 0 / 0 |
| 60 + 20 | 30 | 1,100 / 380 | 960 / 620 | 1,100 / 380 |

*Table 2. Refused bulk / critical records with bulk admitted first. Reversing admission order changes shared-queue losses. Both orders are in the raw data.*

At 90 + 2 over 30 disconnected ticks, capping bulk saves 42 critical records while refusing **80 additional bulk records**. At 60 + 20 over 10 ticks the rigid split loses 160 critical records while spare bulk capacity remains. Both capped designs lose 22 critical records in the longer low-critical-rate outage because the first reconnect arrivals precede the first drain.

**Decision.** Reject a rigid split as a universal protection guarantee. Test a bounded, work-conserving alternative with explicit priority costs and separate evidence of loss. Size the production spool in bytes, including metadata, retries, indexes and crash recovery. Its nominal outage envelope must be measured. Even at steady rates a backlog will not drain unless effective delivery exceeds new arrivals. The [OpenTelemetry resiliency guidance](https://opentelemetry.io/docs/collector/resiliency/) documents analogous finite limits. E4 does not implement a durable protocol or estimate reliability.

## 6. Proposed pilot and falsifiable hypotheses

The [hypothesis ledger](hypotheses.json) records a mechanism, null and numerical criteria for each proposed intervention. The [protocol](STUDY_PROTOCOL.md) defines the controls, measurements, stopping rules and limitations. None of these hypotheses currently has a VM verdict. The margins are proposed budgets for review at C0.

| ID | Proposed primary success criteria | Decision if falsified |
|---|---|---|
| H1 | A machine-only service can complete a verified scan on all 60 supported startup trials per image within 120 seconds of multi-user startup. | Retain the pilot in the lab. |
| H2 | After 90 seconds, no seeded fault permits a false all-clear. Healthy controls still yield ≥99% confirmed windows. | Revise the progress oracle or freshness criteria. |
| H3 | No service is credited for another’s work. At least 297 of 300 supported cases resolve within 30 seconds. | Narrow supported workload types. |
| H4 | All nominal records arrive uniquely. Even under overload every lost record is accounted for, with no repeated logical effects. | Restrict the outage envelope or redesign delivery. |
| H5 | All 240 ineligible assignments are rejected and 40 authorized controls activate exactly once. | Block remote assignment. |
| H6 | All 120 interrupted trials per topology resolve to authorized state with recovery available. | Disable remote trials on that topology. |
| H7 | The protected service and its neighbor stay within a 5% p99 latency margin and a 3% throughput margin, with coverage intact. | Reduce cost or remove that workload from the support matrix. |
| H8 | The selected allocation meets the rare-class target without more than two percentage points of common-case penalty. Every blind promotion is stopped. | Revisit strata, budget and evidence requirements. |
| H9 | No private marker or unauthorized action passes. Approved actions and required public fields survive. | Block the transport until corrected. |
| H10 | Analyst accuracy improves, stays unchanged or falls by less than five percentage points. Review time drops by more than 10%, with no critical unsafe clearances. | Keep the local investigation workflow and reassess exported context. |

### Phased implementation

1. **C0 · Establish comparison data.** Freeze image versions, operations, independent oracles and limits. Capture current desktop behavior and service-only eligibility. Register the hypotheses in a new research session before runtime engineering.
2. **C1 · Protect one service.** Install unattended, reboot without a login, observe an upload directory under a dedicated identity and show the exact scope and last successful job locally. Exercise stop, restart, mount replacement and two services sharing a UID. Keep automatic action off.
3. **C2 · Report to existing operations tools.** Start with minimized local JSON events and a documented collector mapping. Add opt-in authenticated export with offline reconciliation. Run the same trials on a desktop and a headless server using separate identities. Compare workload and neighbor cost. This is the first enterprise pilot.
4. **C3 · Deliver approved policy.** Add inventory, specific group assignments, desired versus committed policy, independent authorization, staged cohorts and operator-visible holds. Use a test manager and a local mirror. Test credential rotation, expiration during disconnection, rollback and fresh SSH access before permitting changes outside the lab.
5. **C4 · Test investigative value.** Compare incident grouping and disposition quality under reduced evidence. Pilot a self-hosted console only after its data contract is stable. Restrict any later response feature to individually authorized, typed, expiring actions. Automatic cross-host containment is outside this proposal.

### The first operator workflow

An inventory lists two upload services. After an upgrade both agents check in. One instance produces a fresh end-to-end observation. The second still reports only the previous instance. The console shows one confirmed service and one unknown, with the last verified time and the mismatch reason. The next deployment group waits. The operator can distinguish a restarted service awaiting its first scan from a disconnected reporter and can request a fresh local check without collecting user files.

This workflow needs three data products. An inventory records expected workloads and authorized retirements. An endpoint status record describes current obligations. An append-only sequence of minimized findings, decisions and loss notices enables reconciliation. Acknowledgment should follow durable receiver commit. Keep host, enrollment epoch, stream and sequence together to distinguish retries from identity replacement.

Do not send private audit exports by default. Preserve unresolved cases as unresolved. [Yang et al.](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin) illustrate why the fractions of benign triggers, attempts and unknown outcomes cannot be collapsed into a single false-positive rate. Measure incident grouping errors, correct abstention and review time before inferring benefit from fewer alerts.

## 7. Limitations and reproducibility

The literature search is targeted. The [review](LITERATURE_REVIEW.md) records selection choices and the transfer limits of each study. E1 evaluates Python contracts on fixtures. E2 explores a deliberately restricted state space under an honest-report assumption. E3 has fixed affected sets, known classes and simplified observation errors. E4 omits storage failures, variable record sizes, competing tenants and variable service times. It assumes a trusted priority label and an in-memory receiver history. All four studies lack an external population sample.

The local environment lacked `/dev/kvm`. No guest, live network rollout, physical performance trial, independent security adjudication, human study or field efficacy measurement occurred. Exact reproduction of the reports establishes only that the saved inputs produce the reported outputs. **No production file was changed.**

From the repository root, with the audited checkout and CPython 3.10.12, run the following offline checks. The first command compares each report in memory and checks selected calculations and local citations. The second runs the existing managed-mode tests.

```sh
python3 -IBS research/proposals/hearthfleet_v1/experiments/verify.py
python3 -B -m unittest HearthAV/tests/unified_core/test_managed.py
```

The next empirical decision is whether a machine can reliably show **which service it protected, when that work was last verified and what remains unknown** across a restart. A successful result would justify a reporting pilot. Authority to change machines remotely requires separate evidence.
