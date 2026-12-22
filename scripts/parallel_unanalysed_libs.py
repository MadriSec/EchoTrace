#!/usr/bin/env python3
"""Run stage 8's SysPart on the unanalysed loaded libraries in parallel.

analyze_unanalysed_loaded_libs.py runs one library at a time. This script runs the same
SysPart call (its run_syspart, same start files, same output folders) for many libraries at
once. Output folders that are already complete are skipped, so the sequential driver, if it
is still running, skips every library finished here when it reaches it.

Usage: parallel_unanalysed_libs.py <workspace> <img_name> <libs_dir> [--jobs N] [--skip NAME ...]
  --skip  loaded library names left out (e.g. libapt-pkg.so.5.0.2: SysPart crashes on it and
          testing its starts one by one takes hours); each gets syspart_failed.txt with the
          reason, which merge_all_syscalls.py treats as unanalysable.
"""
import argparse
import importlib.util
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("workspace")
ap.add_argument("img")
ap.add_argument("libs_dir")
ap.add_argument("--jobs", type=int, default=8)
ap.add_argument("--skip", nargs="*", default=[])
a = ap.parse_args()

ws = Path(a.workspace).resolve()
spec = importlib.util.spec_from_file_location("au", ws / "scripts" / "analyze_unanalysed_loaded_libs.py")
au = importlib.util.module_from_spec(spec)
spec.loader.exec_module(au)

libs_dir = Path(a.libs_dir).resolve()
grouped = au.parse_leftover_file(ws / "dynamic_leftover_after_analyzed_ldd.leftover_by_container.txt")
leftovers = grouped.get(a.img)
if leftovers is None:
    leftovers = [n for names in grouped.values() for n in names]
_, by_name = au.build_lib_index(libs_dir)
ulp = au.build_user_library_path(libs_dir)
start_root = ws / ("startfuncs_unanalysed_%s" % a.img)
out_root = ws / ("syscalls_unanalysed_%s" % a.img)
log = ws / "parallel_unanalysed_progress.log"


def say(msg):
    line = "%s %s" % (datetime.now().isoformat(timespec="seconds"), msg)
    print(line, flush=True)
    with log.open("a") as fh:
        fh.write(line + "\n")


todo = []
for name in sorted(leftovers):
    lib = au.resolve_name(name, by_name)
    if not lib:
        continue
    rel = lib.relative_to(libs_dir)
    sf = start_root / rel.with_suffix(rel.suffix + ".txt")
    funcs = au.exported_functions(lib)
    if not funcs:
        continue
    sf.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(funcs) + "\n"
    if not sf.is_file() or sf.read_text(errors="replace") != content:
        sf.write_text(content)
    od = out_root / rel
    if name in a.skip:
        od.mkdir(parents=True, exist_ok=True)
        (od / "syspart_failed.txt").write_text(
            "skipped (user decision 2026-11-06): SysPart call-graph step crashes on this library; "
            "testing its starts one by one takes hours and ended unanalysable for the same "
            "library in cassandra_5.0.8\n")
        say("SKIP %s user_decision" % name)
        continue
    if au.syspart_output_complete(od, sf):
        continue
    todo.append((name, lib, od, sf, len(funcs)))

say("RUN img=%s libraries=%d jobs=%d" % (a.img, len(todo), a.jobs))


def one(item):
    name, lib, od, sf, n = item
    say("START %s functions=%d" % (name, n))
    rc = au.run_syspart(ws / "SysPartCode", lib, od, sf, ulp)
    s = od / "syscalls.txt"
    cnt = len(s.read_text(errors="replace").splitlines()) if s.is_file() else 0
    say("DONE %s exit=%d syscalls=%d" % (name, rc, cnt))
    return rc


with ThreadPoolExecutor(a.jobs) as ex:
    rcs = [f.result() for f in as_completed([ex.submit(one, t) for t in todo])]
say("FINISHED ok=%d failed=%d" % (rcs.count(0), len(rcs) - rcs.count(0)))
