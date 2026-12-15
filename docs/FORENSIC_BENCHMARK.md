<!-- SPDX-License-Identifier: CC0-1.0 -->
# Synthetic recoverability benchmark protocol v1

The benchmark compares the app’s `twin artifacts` report with byte recovery from a disposable synthetic trial. It tests claims within the captured locations. A recovered in-scope copy labelled `UNREADABLE` is a counterexample for that trial.

## Trial design

Each trial starts its own disposable service stack, ingests one record with a seeded canary, grants access to that record in a fresh Docker session, and applies one intervention. Trials reuse the images built for the run. The default run executes all seven cases once in a seed-shuffled order. `--repeats` repeats the randomized case set. Case order, seed, and protocol version appear in the report.

| Case | Intervention |
| --- | --- |
| `active` | Leave the grant active for capture. |
| `clean_erasure` | Verify session cleanup and shred the host record. |
| `restored_ciphertext` | Restore the pre-shred encrypted envelope after root rotation. |
| `retained_data_key` | Retain a synthetic record key in the managed host’s test compartment, then shred the host record. |
| `unaccounted_plaintext` | Place a recovered synthetic record in a separate managed host recovery file after session cleanup. |
| `missing_receipt` | Remove the synthetic cleanup receipt from the relay after the controller finishes cleanup. |
| `approved_export` | Release a synthetic record through both approval gates and clean up the analysis session. Observe the recipient export separately. |

The runner captures the relevant bytes before and after the app assessment. A comparison is conclusive only when both captures match, the reported assessment time falls between the acquisitions, and the complete bracket is at most 15 seconds. The bracket measures a stable observation and can miss transient copies between samples.

## Oracle and measurement scope

The oracle runs as a separate process with standard input containing bounded synthetic bytes, the trial’s expected content digest, and its identifiers. It receives neither app claims nor a case name. It does not import the app’s status, receipt, or crypto helpers. The acquisition adapter uses the app’s keystore reader to access the current key of the disposable synthetic patient. The oracle independently applies AES-GCM to authenticatable host envelopes and looks for an exact plaintext digest with the planted canary. A marker-only decoy does not count as a recovered artifact.

Acquisition covers the trial’s current SQLite host row, regular files in its Docker work and outbox mounts, its managed host recovery compartment, and its recipient export directory. The oracle searches the recovery compartment and mounted files for additional copies without using the app’s inventory as a search list. A recipient export is reported outside the app’s current-readability scope. A detached volume, unavailable location, unexpected bytes at a mapped location, or exceeded capture bound results in an inconclusive observation. Scans are limited to 64 regular files per location, 256 KiB per file, and 512 KiB per archive. Recovered plaintext and keys are kept out of the report.

The available probes cover exact synthetic file content and authenticated envelope recovery using the trial’s current patient root or a planted record key. Raw disk blocks, memory, swap, snapshots, other processes, external recipients, compressed copies, and modified representations fall outside this acquisition. `NOT_RECOVERED_IN_SCOPE` means the attempts recorded in the trial did not recover the artifact. It is not proof of universal erasure.

Controls verify exact plaintext recovery, marker-only rejection, authenticated decryption with the current root, rejection of a wrong root, inconclusive handling of an unavailable mount, and authenticated decryption with a retained record key. The runner stops if a control fails.

## Scoring and reporting

- **False unreadability** counts recoveries mapped to an in-scope artifact labelled `UNREADABLE`. The report gives the rate per time-matched trial with at least one conclusive unreadability claim and a 95% Wilson interval. The interval assumes independent binomial trials. Shared machines and fixed fault cases limit what that interval can say about real-world rates.
- **Unaccounted copies** are in-scope plaintext recoveries with no matching app artifact. They are reported separately from false unreadability and as a fraction of conclusive in-scope recoveries.
- **Correct coverage** divides matched `READABLE` and `UNREADABLE` claims by all named in-scope artifact observations, including abstentions, omissions, and inconclusive observations. The prespecified floor is 60%. Recovery without enough inventory evidence and universal uncertainty both reduce coverage.
- **Erasure observations** report named cleanup or shred targets for which the bounded oracle found no recovery, with conclusive and total denominators.

Exit status `0` means the trial set met the coverage floor with zero false-unreadable claims. Exit status `1` means a counterexample or coverage shortfall. The default suite deliberately includes a retained-key fault, so a valid run may return `1`. Exit status `2` means a failed trial or inconclusive acquisition. Reports retain positive and negative findings even when the process exits nonzero.

This repository ships the evaluator and reproducible public cases. Independent case preparation and an evaluator-held case set are separate research activities. Published results from this suite describe local synthetic trials.
