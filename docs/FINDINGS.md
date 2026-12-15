<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Careless-behaviour benchmark

The runner prints the outcome and observation for each experiment. Network tests use a controlled Docker sink and synthetic canaries. They make no requests to public services.

The first Docker Desktop run on 19 November 2026 found that a new read could succeed immediately after lease expiry while the core was between polls. A separate deadline timer now revokes new workspace reads independently of the relay loop. On rerun, the post-expiry read was blocked and cleanup produced a witnessed receipt.

The rerun reported six cases as `PREVENTED` and four as `RECORDED`. Uploads, telemetry, writes outside the allowed mounts, core dumps in the workspace, and new reads after lease expiry were blocked. The crash probe was interrupted by removal of the analysis container, and the workspace volume was removed. The `/dev/shm` write succeeded and its private mount was removed on close. Both refused exports were logged and the replica requested a separate grant.

Crash cleanup involves a race between the immediate probe and the supervisor that stops analysis. If the probe observes plaintext after the core crashes, the case reports `MISSED` even when cleanup removes the volume shortly afterward. The patient still requires a witnessed receipt to report erasure.

During verification of the artifact-lineage milestone, the crash probe observed readable plaintext before the supervisor finished removing the workspace. The benchmark recorded the readable copy as a miss, even though cleanup removed the volume. A separate expiry probe was terminated before it could report a read. The benchmark now reports that interruption separately from a completed read probe and still requires a verified expiry receipt.

On the next run, container removal interrupted the crash probe, the workspace volume was removed, and the lease-expiry case verified its cleanup receipt. The run reported six cases as `PREVENTED` and four as `RECORDED`. The two crash outcomes reflect which operation completed first in each run.
