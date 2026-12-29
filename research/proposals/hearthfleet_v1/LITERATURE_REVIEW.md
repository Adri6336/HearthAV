# HearthFleet v1 literature review

**Research question.** Under what conditions can an administrator infer that a Linux service is protected, that its evidence arrived intact, and that it is safe to expand a change to other machines?

[Proposal](SCIENTIFIC_REPORT_AND_PROPOSALS.md) · [Source audit](HEARTHAV_CAPABILITY_AUDIT.md) · [Research design](STUDY_PROTOCOL.md)

## 1. Scope and search method

This is a targeted narrative review for an engineering proposal. The search closed on 29 December 2026. The bibliography contains **32 research works and 9 technical references**. The research works include conference papers, a workshop paper, journal articles, systems experience reports and a technical report. A standard documents a mechanism or design goal. It provides no empirical effect estimate.

We searched the public web, including an academic literature search, and checked proceedings pages, author copies, publication repositories and specification texts. USENIX Security, OSDI, NSDI, SOUPS, SOSP, SoCC, IEEE S&P, ACSAC and ACM publications were particularly relevant. We used source records or abstracts for scope and inspected selected full texts for technical mechanisms and numeric claims. We did not retrieve every full text. The following query families describe the search so another reviewer can extend it.

| Topic | Representative search terms | What qualified for inclusion |
|---|---|---|
| Workload boundaries | Linux cgroup identity, namespaced audit, eBPF overhead untraced processes, system auditing event loss | Identifiable subject, visibility limit, queue behavior or measured collateral cost |
| Fleet changes | safe deployment, configuration testing, staged rollouts, partition failures, update management administrators, signing roles | Described transition, observed failure, operator study or explicit authority model |
| Evidence and action | endpoint provenance, SIEM alert fatigue, SOC benign triggers, gray failures, privacy analytics | Defined source of ground truth, aggregation boundary or decision task |
| Valid inference | incomplete data sharp bounds, unreliable failure detectors, cluster sample size, benchmarking repetition, confidence sequences | Method connected to a specific estimand or decision in this protocol |

We preferred original studies with stated conditions over product comparisons. We omitted vulnerability demonstrations, marketing claims, untraceable prevalence numbers and duplicates of a published paper. Each entry records a finding, a limit and the design decision it informs. IDs identify works, not independent replications. The search favors English-language, publicly accessible systems research. There is no comprehensive database export, preregistered screening flow or pooled effect estimate. Several studies concern related problems on different platforms. The analogies below are hypotheses to test.

## 2. Workload identity, event completeness and collateral cost

**W1.** S. Y. Lim, B. Stelea, X. Han and T. Pasquier. [Secure Namespaced Kernel Audit for Containers](https://tfjmp.org/publications/2021-socc.pdf). ACM SoCC, 2021, §3.1 and Fig. 3. The sABPF prototype scopes auditing hierarchically at pod and child cgroups. It uses kernel changes. Specify whether descendant services count in a scope and verify each supported stock kernel independently.

**W2.** S. Yang, B. B. Kang and J. Nam. [Optimus: association-based dynamic system call filtering for container attack surface reduction](https://cysec.kr/publications/optimus.pdf). *Journal of Cloud Computing* 13, 71, 2024, Fig. 2 discussion. The profiler builds namespace mappings during container startup and excludes containers already running when it starts. This dependency illustrates a discovery problem. Reconciliation after an agent restart needs a separate test from following a new launch.

**W3.** Q. Deng et al. [ConProv: A Container-Aware Provenance System for Attack Investigation](https://www.acsac.org/2024/program/final/s230.html). ACSAC, 2024, [presentation, slides 8–9](https://www.acsac.org/2024/files/web/slides/deng-230-conprov.pdf#page=8). The design combines cgroup filtering with path resolution sensitive to file type. In HearthAV a path string alone cannot distinguish two mount views. Bind the local object and scope separately. The study does not certify arbitrary storage drivers.

**W4.** R. Sekar, H. Kimm and R. Aich. [eAudit: A Fast, Scalable and Deployable Audit Data Collection System](https://www.seclab.cs.sunysb.edu/seclab/pubs/eaudit.pdf). IEEE S&P, 2024, §§2.2, 3.5 and Figs. 8–9. Larger buffers absorb some bursts. A sustained service deficit still accumulates backlog. Measure the arrival envelope, age of the oldest record and losses alongside throughput. Their collector differs from a disconnected disk spool.

**W5.** V. Gandhi et al. [Rethinking System Audit Architectures for High Event Coverage and Synchronous Log Availability](https://www.usenix.org/conference/usenixsecurity23/presentation/gandhi). USENIX Security, 2023, [Table 1](https://www.usenix.org/system/files/usenixsecurity23-gandhi.pdf#page=4). Across the seven evaluated rulesets, even the highest mean event coverage was 15.4% on their test cases. This metric depends on the required event set. An exporter can deliver every collected row while missing the required observations upstream. Test capture separately from receipt.

**W6.** P. Jiang et al. [Auditing Frameworks Need Resource Isolation: A Systematic Study on the Super Producer Threat to System Auditing and Its Mitigation](https://www.usenix.org/conference/usenixsecurity23/presentation/jiang-peng). USENIX Security, 2023. The authors investigate shared-resource interference. Their prototype averaged 6.58% application overhead relative to vanilla Linux across eight hardware configurations. Both isolation and its cost deserve measurement. Their average supplies no latency budget for a different monitor.

**W7.** M. Craun et al. [Eliminating eBPF Tracing Overhead on Untraced Processes](https://people.cs.vt.edu/djwillia/papers/ebpf24-mookernel.pdf). ACM Workshop on eBPF and Kernel Extensions, 2024, §2.2.2. An excluded Memcached workload still lost 2.7% throughput in the in-eBPF filtering setup. Include an unmonitored neighbor in every performance comparison. The size of the effect depends on which hooks run and how often.

**W8.** J. Khalid et al. [Iron: Isolating Network-based CPU in Container Environments](https://www.usenix.org/conference/nsdi18/presentation/khalid). NSDI, 2018. Container accounting missed some network stack work, which the prototype charged and isolated differently. Measure host CPU and application-level effects alongside service cgroup counters. The study concerns network processing on its tested stack.

**Synthesis.** A monitoring policy makes three distinct promises. It identifies the right workload, captures the required event and preserves enough evidence to act. W1–W3 motivate incarnation-aware scope. W4–W6 separate capture from transport. W7–W8 require measuring the effect outside the watched workload. These become H1–H4 and H7 in the protocol.

## 3. Who may select, authorize and roll out an update?

**U1.** J. Samuel, N. Mathewson, J. Cappos and R. Dingledine. [Survivable Key Compromise in Software Update Systems](https://ssl.engineering.nyu.edu/papers/samuel_tuf_ccs_2010.pdf). ACM CCS, 2010, §§3.2, 6–7. The Update Framework distinguishes authenticity, freshness and repository consistency. Scope authorities by duty and exercise key rotation. Separation depends on operationally independent custody. A valid update can still be incompatible.

**U2.** T. K. Kuppusamy, L. A. DeLong and J. Cappos. [Uptane: Security and Customizability of Software Updates for Vehicles](https://uptane.org/papers/kuppusamy_IEEEVT_2018.pdf). *IEEE Vehicular Technology Magazine* 13(1), 2018. The director chooses targets using device inventory. Full verification compares selections with independently approved artifacts. Apply this distinction between assigning a policy and approving its content. Automotive assumptions about devices and repositories require adaptation.

**U3.** C. Tang et al. [Holistic Configuration Management at Facebook](https://sigops.org/s/conferences/sosp/2015/current/2015-Monterey/printable/008-tang.pdf). SOSP, 2015, §§3.3 and 6.4. A 20-server canary exposed one runtime mismatch using unchanged servers as a reference. Another overload appeared only at greater scale. Pair canaries with controls and require a second load stage. Host count alone cannot validate a scale-dependent failure.

**U4.** X. Sun et al. [Testing Configuration Changes in Context to Prevent Production Failures](https://www.usenix.org/conference/osdi20/presentation/sun). OSDI, 2020, [Table 5](https://files.usenix.org/s3fs-public/cdn/osdi20-sun.pdf#page=10). Generated tests detected 51 of 64 failure-inducing configuration changes in five systems. Test rewrites increased the count to 62. Results depend on exercised behavior. Validate a policy against actual agent versions and workload paths, including the previous supported agent.

**U5.** Z. Li et al. [Gandalf: An Intelligent, End-To-End Analytics Service for Safe Deployment in Large-Scale Cloud Infrastructure](https://www.usenix.org/conference/nsdi20/presentation/li). NSDI, 2020. Azure used immediate and longer-horizon monitoring and reported different performance for data and control planes. A fast pass may precede a delayed failure. Keep observation windows open through renewal and restart. No Azure error rate enters our risk model.

**U6.** B. Leonhardi et al. [PIMS: Fleet-Wide Datacenter Maintenance with Minimal Capacity Buffer and Predictable Latency](https://www.usenix.org/conference/osdi26/presentation/leonhardi). OSDI, 2026, operational systems track. Meta coordinates maintenance with placement, fault domains and capacity agreements. A mixed enterprise may lack that information. Defer automatic promotion for a replicated service whose disruption budget is unknown.

**U7.** A. Alquraan, H. Takruri, M. Alfatafta and S. Al-Kiswany. [An Analysis of Network-Partitioning Failures in Cloud Systems](https://www.usenix.org/conference/osdi18/presentation/alquraan). OSDI, 2018. The authors examined 136 partition-related failures in 25 systems. Isolating a single node sufficed for many observed failures. Test disconnection at each transition and loss of the final receipt. A selected failure corpus cannot estimate how often a fleet disconnects.

**U8.** F. Li et al. [Keepers of the Machines: Examining How System Administrators Manage Software Updates For Multiple Machines](https://www.usenix.org/conference/soups2019/presentation/li). SOUPS, 2019. The authors surveyed 102 administrators and interviewed 17, including 16 survey participants ([§3.3](https://www.usenix.org/system/files/soups2019-li.pdf)). They identified five stages of update work. Preserve previews, scheduling, post-install verification and an audit of what changed. Self-reported practice cannot establish reliability.

**U9.** C. Tiefenau, M. Häring, K. Krombholz and E. von Zezschwitz. [Security, Availability, and Multiple Information Sources: Exploring Update Behavior of System Administrators](https://www.usenix.org/conference/soups2020/presentation/tiefenau). SOUPS, 2020. Interviews and survey evidence connect uncertainty about effects and downtime to operational friction. Give operators impact estimates, exceptions with expiry and a tested recovery path. Validate the interface separately with administrators.

**Synthesis.** U1–U2 constrain who can approve a change. U3–U7 address whether that change will work under load and disconnection. U8–U9 explain why an organization needs evidence to schedule the work. A correct signature, a successful startup and an acceptable rollout are three separate decisions. H5–H6 and H8–H9 test them separately.

## 4. Endpoint evidence, privacy and operator decisions

**A1.** P. Huang et al. [Capturing and Enhancing In Situ System Observability for Failure Detection](https://www.usenix.org/conference/osdi18/presentation/huang). OSDI, 2018. Panorama detected all 15 reproduced gray failures in under seven seconds by using observations from requesters. This small reproduced set motivates an independent request through the upload service. It supplies no seven-second guarantee for an antivirus.

**A2.** P. Gao et al. [SAQL: A Stream-based Query System for Real-Time Abnormal System Behavior Detection](https://www.usenix.org/conference/usenixsecurity18/presentation/gao-peng). USENIX Security, 2018. The evaluation used 3.3 billion events from 150 hosts, totaling 1.1 TB. Typed streaming queries can support investigation at that site. Whether selected fields survive minimization must be measured against paired full and reduced records.

**A3.** B. Zhang et al. [TAPAS: An Efficient Online APT Detection with Task-guided Process Provenance Graph Segmentation and Analysis](https://www.usenix.org/conference/usenixsecurity25/presentation/zhang-bo-tapas). USENIX Security, 2025. Task-guided segmentation addresses the storage and processing costs of long-lived provenance graphs. This motivates bounded local summaries. Their model and event representation differ from a redacted endpoint stream. Measure missing joins before enabling cross-machine correlation.

**A4.** A. Virkud et al. [How does Endpoint Detection use the MITRE ATT&CK Framework?](https://www.usenix.org/conference/usenixsecurity24/presentation/virkud). USENIX Security, 2024. The analysis of commercial rules and Sigma examined consistency across 37 threat entities. Shared labels do not uniquely specify detection behavior. Score the recorded decision for each test scenario. The authors examined rule metadata, so the study cannot rank deployed agents.

**A5.** B. A. Alahmadi, L. Axon and I. Martinovic. [99% False Positives: A Qualitative Study of SOC Analysts’ Perspectives on Security Alarms](https://www.usenix.org/conference/usenixsecurity22/presentation/alahmadi). USENIX Security, 2022. A survey of 20 and a qualitative follow-up involving 21 practitioners identified difficulties validating alarms and transferring context. Measure disposition quality and time together. The title expresses a perception, with no universal false-positive estimate.

**A6.** L. Yang et al. [True Attacks, Attack Attempts, or Benign Triggers? An Empirical Measurement of Network Alerts in a Security Operations Center](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin). USENIX Security, 2024, [Table 4](https://www.usenix.org/system/files/usenixsecurity24-yang-limin.pdf#page=9). In the table’s 14,429,534-alert subset, 1,114 alerts were linked to known successful attacks and 23.72% remained unknown. Keep unknown, unsuccessful attempt and benign disposition separate. This is one network SOC with incomplete labels. Neither the full study volume nor the table fraction supplies a Linux endpoint prior.

**A7.** A. Bittau et al. [Prochlo: Strong Privacy for Analytics in the Crowd](https://research.google/pubs/prochlo-strong-privacy-for-analytics-in-the-crowd/). SOSP, 2017. Encoding, shuffling and aggregation separate collection from population analysis. A rare incident tied to a named device serves a different purpose. Give attributable evidence its own access and retention policy. Pseudonymous identifiers still support linkage.

**A8.** Q. Song et al. [vCause: Efficient and Verifiable Causality Analysis for Cloud-based Endpoint Auditing](https://www.usenix.org/conference/usenixsecurity26/presentation/song-qiyang). USENIX Security, 2026. The authors separate verification of cloud analysis from the integrity of stored logs. This identifies a limit of simple audit receipts. A recorded receipt cannot establish that a later incident grouping is correct. Retain the ability to reconcile with source evidence.

**A9.** R. Zhang et al. [HyperAudit: Towards User Transparent and Highly Efficient System Auditing for Cloud Platforms](https://www.usenix.org/conference/usenixsecurity26/presentation/zhang-renpeng). USENIX Security, 2026. The prototype moves collection across a hypervisor trust boundary. A stock in-guest installation lacks this independence. Limit conclusions to monitored failures under an honest local kernel and explicitly identify the residual trust assumption.

**Synthesis.** A1 supplies an external measure of progress. A2–A6 ask whether a smaller feed still answers the operator’s question. A7–A9 explain why more centralized evidence can introduce additional privacy and trust costs. Measure misgrouping, unresolved cases and disclosure before considering automatic responses. These decisions inform H2, H4 and H10.

## 5. Measurement and inference

**M1.** T. D. Chandra and S. Toueg. [Unreliable Failure Detectors for Reliable Distributed Systems](https://ecommons.cornell.edu/entities/publication/7948ff49-7263-49f8-a29b-d062e7cbb240). Cornell technical report, 1995. Completeness and accuracy describe distinct properties of a failure detector. A timeout leaves several possible causes. A console should report when the evidence ceased and what remains uncertain. The underlying model concerns crashes, not arbitrary dishonest agents.

**M2.** J. L. Horowitz and C. F. Manski. [Identification and estimation of statistical functionals using incomplete data](https://www.sciencedirect.com/science/article/pii/S030440760500062X). *Journal of Econometrics* 132(2), 445–459, 2006. Incomplete observations often permit bounds without a defensible model of missingness. E2 derives the elementary finite binary case. Its bounds require a correct inventory and truthful observed outcomes.

**M3.** T. Kalibera and R. Jones. [Rigorous Benchmarking in Reasonable Time](https://kar.kent.ac.uk/33611/). ISMM, 2013, [DOI](https://doi.org/10.1145/2464157.2464160). Repetition should reflect the levels at which variability enters a system and estimates should express effect size uncertainty. Repeat images and cold boots, pair runs and report workload effects. Many requests within one run share its environment.

**M4.** C. Leyrat, S. Eldridge, M. Taljaard and K. Hemming. [Practical considerations for sample size calculation for cluster randomized trials](https://pubmed.ncbi.nlm.nih.gov/38477482/). *Journal of Epidemiology and Population Health* 72(1), 2024. Within-cluster correlation changes statistical power. The methodological analogy concerns shared site and image effects. No health-study parameter transfers to Linux. Estimate clustering in a separate pilot before choosing field sample size.

**M5.** S. R. Howard, A. Ramdas, J. McAuliffe and J. Sekhon. [Time-uniform, nonparametric, nonasymptotic confidence sequences](https://doi.org/10.1214/20-AOS1991). *Annals of Statistics* 49(2), 2021, [author version](https://arxiv.org/abs/1810.08240). A time-uniform construction can accommodate repeated looks under its assumptions. We choose fixed decision windows with early safety stops. A continuously refreshed ordinary interval would need different justification.

**M6.** D. Arp et al. [Dos and Don'ts of Machine Learning in Computer Security](https://www.usenix.org/conference/usenixsecurity22/presentation/arp). USENIX Security, 2022. The authors examined 30 papers and demonstrated how evaluation choices can mislead. Hold out scenario families, time periods and sites. This recommendation extends a methodological lesson to a deterministic monitor. No classifier is trained here.

## 6. Technical references and their limits

| ID | Primary document | Use in this proposal |
|---|---|---|
| T1 | [Linux cgroup v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html) | Membership can change during enumeration. Reconcile at startup and after a move. Test available resource controllers per image. |
| T2 | [systemd journal fields, v257](https://www.freedesktop.org/software/systemd/man/257/systemd.journal-fields.html) | Unit, cgroup and invocation metadata describe different scopes. Check metadata availability on the actual supported systemd release. |
| T3 | [Linux fanotify(7)](https://www.man7.org/linux/man-pages/man7/fanotify.7.html) | Directory marks do not imply recursive coverage. Queue overflow requires a visible gap. |
| T4 | [NIST SP 800-207, Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final) | Authenticate devices and operators separately. Network location grants no administrative authority. |
| T5 | [The Update Framework security model](https://theupdateframework.io/docs/security/) | Review consistency, freshness, bounded downloads and role separation. No claim of TUF conformance. |
| T6 | [OpenTelemetry Collector resiliency](https://opentelemetry.io/docs/collector/resiliency/) | Bounded queues, retry limits and persistent storage require explicit capacity and loss monitoring. |
| T7 | [RFC 9334, Remote ATtestation procedureS Architecture](https://www.rfc-editor.org/rfc/rfc9334.html) | Distinguish a device report from a verifier’s appraisal. Hardware attestation is outside this first study. |
| T8 | [NIST Dataplot, Exact Binomial](https://www.itl.nist.gov/div898/software/dataplot/refman2/auxillar/exacbino.htm) | E3 uses the zero-event one-sided special case only for independent, fully observed trials. |
| T9 | [Google SRE Workbook, Canarying Releases](https://sre.google/workbook/canarying-releases/) | Define exposure, control and evaluation period. This practitioner reference supplies no universal rollout percentages. |

## 7. What the literature leaves open

No work in this set establishes that a small self-hosted fleet can rely on an in-guest agent’s heartbeat as evidence of a particular service’s protection through a kernel upgrade. The candidate design combines independently enumerated scopes, explicit unknowns, infrequent external checks and a local authority to refuse an update. It may fail if inventory is incomplete, probes do not exercise the relevant path or the pilot systematically avoids the most fragile workloads. The study compares agent reports with independent observations and records what the pilot cannot resolve.
