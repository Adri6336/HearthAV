# Desktop lifecycle failure injection

The [initial installer audit](audit-distro.md) addressed competing updaters, startup readiness and several rollback failures. This follow-up exercises additional transitions on the revised source, corresponding to candidate `dc522124319adbf4dd6415eb2e5073814618edcc897d5e9e19410f45bbb261f1`. These are local fault-injection tests, separate from guest evidence. The harness ran as an ordinary user with temporary home, application, configuration and binary directories, mock service calls, and no host installations.

## Before remediation

| ID | Transition and injected condition | Observation | Required retest |
| --- | --- | --- | --- |
| L1 | Fresh native install with a Documents folder. Decline the final core authorization. | The app and menu rolled back, but all three generated decoys remained in the home directory without an installed app. | Roll back newly generated, unchanged decoys. Preserve earlier files, unrelated records, edits and user data. |
| L2 | Removal with an existing preview Bash inspector startup entry. Decline the core removal prompt. | The app stayed while the inspector's sign-in entry was gone. | Leave the original startup file intact on rejection. Still remove the matching entry on success. |
| L3 | Upgrade or remove an app with a configured monitor. Simulate a successful disable followed by failed user daemon reload. | Both operations exited with the old app intact, the monitor unit absent and no restoration attempt. This happens before the replacement monitor exists. | Recover the old unit and attempt to restore the previous service. Surface any remaining service failure. |
| L4 | Publish a first core file. Simulate an I/O failure at the final replace. | The temporary executable remained under the core directory. Rolling back an empty previous inventory then raised directory-not-empty. This residue also prevents a clean inventory on the next attempt. | Remove only the unpublished temporary file on write, mode or rename error. Confirm a clean rollback and successful retry. |

The tests call the real desktop publication and removal paths with a mocked administrator decision. L3 drives the real user service file updates with a stubbed systemctl wrapper. L4 calls the core publication function with all paths redirected to a temporary tree. No package manager, system service, firewall or permanent user state participated.

## Corrections and verification

- **L1.** Provisioning now returns the identities of newly added decoys through an optional tracking set. Rollback limits cleanup to that set and still requires the authenticated manifest, original identity and unchanged contents. A failed fresh install preserved an edited credential fixture and the pre-existing document. A failed upgrade removed the new document decoy and preserved both earlier credential decoys byte for byte on their original inodes.
- **L2.** A failed removal restores the inspector startup selection if it existed before removal. The original contents survived a simulated authorization decline. A successful second removal cleared the entry and app.
- **L3.** If suspending the old service fails after removing the unit, setup reinstates the unit and requests startup before propagating the failure. Both paths attempted disable, reload, reload and enable in order. The mock supplied a fresh monitoring report from the expected PID. An unavailable service manager can still prevent activation, so a failed rollback requires checking the actual service.
- **L4.** The core publisher now unlinks the temporary file when publication fails. Simulated mode-setting and rename failures left no temporary file. Each empty rollback removed both temporary directories and a subsequent publication succeeded.

I ran the five new test methods against the source of the earlier candidate. Three assertions failed and two expected files were absent. The same five tests passed with the fixes. All 34 installer tests and nine decoy safety tests passed, with ResourceWarning treated as an error.

```sh
python3 -IB -W error::ResourceWarning -m unittest discover -s HearthAV -p test_setup_desktop.py
python3 -IB -W error::ResourceWarning -m unittest discover -s HearthAV -p test_decoy_safety.py
```

The tests exercise handled exceptions. They do not establish atomic recovery after a power loss, abrupt process termination, or multiple simultaneous storage and service failures.

## VM2 follow-up before remediation

The Fedora 45 guest retained only one managed record after a signed-preview upgrade and reboot. The original files remained and a second document decoy appeared. The manifest recorded device and inode numbers. A changed device number can retire an otherwise unchanged record. Reproduce that condition without touching any mounts and compare the guest device, filesystem identifier, inode, change timestamp and bytes across reboot.

Require a verified legacy record on the current device before adding its filesystem identifier and change timestamp. A device change is acceptable only for a generated, authenticated record with a matching nonzero filesystem identifier, exact inode, nanosecond change timestamp and byte digest, plus existing owner, link and path checks. Any mismatch, unavailable identifier during a device change, or insufficient legacy evidence must fail closed. Preserve edited files, retired credentials and the ordinary same-device checks.

## VM2 correction and local retest

The guest comparison found device numbers 50 and 51 for the Fedora home subvolume with the same filesystem identifier. Before editing, I reproduced the same result without a reboot by changing only the recorded device numbers in a disposable authenticated manifest. Three decoys became one managed record and two document decoys existed on disk. The first document changed the document-name sampling pool.

The corrected provisioner records the filesystem identifier from the open file. A verified legacy record is enriched only after the original device, inode and content checks pass. On a device change the scanner now requires an existing nonzero filesystem identifier matching the pinned descriptor and a recorded matching change timestamp. It refreshes the device number only after verifying the original inode, ownership, link count, path stability and exact digest. Retired credentials and unrelated files do not inherit this exception.

- The local upgrade and simulated reboot preserved all three records, armed all three watches and left a single document decoy. Cleanup removed exactly three untouched decoys.
- Direct cleanup after a simulated reboot removed two of three decoys, preserving the edited file. Changed or absent identifiers, changed timestamps, changed inode numbers, altered digests and unavailable filesystem data during device changes were rejected.
- All 12 decoy safety tests and 34 installer tests passed. The three new cases use a deterministic filesystem identifier for repeatability. A separate end-to-end fixture with the host filesystem's actual identifier also passed.

These changes cannot reclaim previously orphaned files after the identity evidence has already been discarded. Reinstalling alone cannot safely authorize removal of such files. The [guest report](vm-lifecycle.md) records independent VM testing.
