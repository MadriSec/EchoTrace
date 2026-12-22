# Latest-version pipeline

The scripts and `runc.txt` in this folder produced the latest-version results: 10 newer images (Cassandra 5.0.8, ZooKeeper 3.9.5, Tomcat 11.0.22, Solr 10.0.0, Groovy 5.0.6, OrientDB 3.2.53, Jetty 12.1.10, Elasticsearch 7.1.0, Storm 2.8.8, JRuby 10.1.0.0; JDK 8 to 25). They are kept exactly as they ran.

The JDK 8 results (10 images rebuilt on Debian 10 with Temurin 8u504) were produced with `scripts/` and `runc.txt` at the repository root, driven by `scripts/run_jdk8_target.sh`.

## Why a separate folder

Both pipelines started from the same `scripts/` and were changed in parallel. Ten scripts they share now differ, and neither version is a superset of the other:

- `analyse_jna_ffi.py`, `analyze_unanalysed_loaded_libs.py`, `automate_syscall_analysis.sh`, `compute_syscalls_lowmem.sh`, `extract_container_jdk.py`, `lib/JrtDumper.java`, `merge_all_syscalls.py`, `symbolize_dataset.py`, `sysdig_unified.sh`, `verify_seccomp_profile.sh`.

For example, here `automate_syscall_analysis.sh` adds `main` (and `uumain` for uutils binaries) as start functions next to `_start`, and `sysdig_unified.sh` matches the container by id as well as by name. Merging the two sets would give scripts that never ran, so each set is kept as it ran. `runc.txt` also differs.

## Detector

Both pipelines used the bytecode detector in `src/` (RTA virtual dispatch, class initializers, container runtime passed to the SootUp detectors). The result folders record it as commit `89bf135`, whose changes are in this repository. `run_latest_target.sh` takes the detector build from `DETECTOR_REPO` (default: the checkout it runs in) and writes the commit to `detector_commit.txt`.

## Running it

The driver expects these scripts in the `scripts/` folder of a built checkout. Copy them over the root `scripts/` of a separate checkout:

```bash
git worktree add ../EchoTrace_latest HEAD
cp -a pipelines/latest_versions/scripts/. ../EchoTrace_latest/scripts/
cp pipelines/latest_versions/runc.txt ../EchoTrace_latest/runc.txt
cd ../EchoTrace_latest
./build.sh
mvn -q dependency:build-classpath -Dmdep.outputFile=target/.classpath
bash scripts/run_latest_target.sh tomcat_11.0.22
```

See the header of `scripts/run_latest_target.sh` for the stages, the per-target workspaces and the `SysPartCode/` link tree it uses. Results land in `Final_results_latest_versions/<target>/`.

When the detector build is not the checkout itself (`DETECTOR_REPO` set), stage 4 also runs the checkout's own `PrototypeFinal` into a side folder (`stage4_unpatched`) for a before/after count. That count is not used by the profile.
