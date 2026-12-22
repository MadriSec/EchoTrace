#!/bin/bash
# Redo stage 7's executed-binary analysis of a JDK 8 target from the symbolized binaries (entry
# points _start/main), without runc (covered by runc.txt), then continue the pipeline.
# Usage: redo_binaries_jdk8.sh <target> <next stage: 8 or 9>
set -u
T=$1 NEXT=$2
REPO=/home/rupesh.punna/Tutorial/EchoTrace
WS=$REPO/jdk8_workspaces/$T
FIN=$REPO/Final_results_JDK8/$T
rm -f "$FIN/.prepared_through"
# a finished run's workspace sits in WS/Final_results: the pipeline moves it back (nothing runs)
STOP_AFTER=8 SKIP_STAGES="6" bash "$REPO/scripts/run_jdk8_target.sh" "$T" 9 > /dev/null 2>&1
rm -f "$FIN/.prepared_through"
rm -rf "${WS:?}/syscalls_BIN_${T}"
cd "$WS" && bash "$WS/scripts/automate_syscall_analysis.sh" --binary-dir "$FIN/Dataset_symbolized/LIBS_$T" \
    --binaries-dir "$FIN/Dataset_symbolized/BINARIES_$T" --binaries-only --startfunc-dir "$WS/outputs_$T" \
    --output-dir "$WS/syscalls_output_$T" --img-name "$T" --log > "$WS/stage7_binaries_redo.log" 2>&1
echo "$(date '+%F %T') $T binaries redone: $(ls "$WS/syscalls_BIN_$T" | tr '\n' ' ')"
SKIP_STAGES="6" bash "$REPO/scripts/run_jdk8_target.sh" "$T" "$NEXT" > /dev/null 2>&1
echo "$(date '+%F %T') $T done exit=$? $(grep -m1 RESULT= "$FIN/Binary_Analysis/syscalls_output_$T/seccomp_runtime_test.log" 2>/dev/null)"
