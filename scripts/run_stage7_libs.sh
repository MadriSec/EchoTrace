#!/bin/bash
# Stage 7 (SysPart) for only the named start files of a target, with the pipeline's own script and
# arguments, so each library is analysed exactly as a full stage-7 run would analyse it.
# Usage: run_stage7_libs.sh <target> <start file relative to outputs_<t>>...
set -u
T=$1; shift
REPO=/home/rupesh.punna/Tutorial/EchoTrace
WS=$REPO/jdk8_workspaces/$T
OUT=$WS/outputs_$T; [ -d "$OUT" ] || OUT=$REPO/Final_results_JDK8/$T/Bytecode_Analysis/outputs_$T
SLIBS=$REPO/Final_results_JDK8/$T/Dataset_symbolized/LIBS_$T
SEL=$WS/stage7_selected_startfuncs
rm -rf "${SEL:?}"; mkdir -p "$SEL"
for f in "$@"; do mkdir -p "$SEL/$(dirname "$f")"; cp "$OUT/$f" "$SEL/$f"; done
cd "$WS"
# libraries only: a --binaries-dir that does not exist stops the script from picking up the
# workspace's stripped BINARIES_<t> on its own (stage 7 analyses the symbolized binaries)
bash "$WS/scripts/automate_syscall_analysis.sh" --binary-dir "$SLIBS" --startfunc-dir "$SEL" --binaries-dir "$WS/.no_binaries" \
    --output-dir "$WS/syscalls_output_$T" --img-name "$T" --log
