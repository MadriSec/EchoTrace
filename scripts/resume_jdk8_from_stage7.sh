#!/bin/bash
# Resume a JDK 8 target whose run died in stage 7 or 8: SysPart only the libraries that have no
# result yet or whose start file changed after their result (each from its full start file, as
# stage 7 does), then continue the pipeline from stage 8.
# Usage: resume_jdk8_from_stage7.sh <target>
set -u
T=$1
REPO=/home/rupesh.punna/Tutorial/EchoTrace
WS=$REPO/jdk8_workspaces/$T
OUT=$WS/outputs_$T; [ -d "$OUT" ] || OUT=$REPO/Final_results_JDK8/$T/Bytecode_Analysis/outputs_$T
SO=$WS/syscalls_output_$T
MANUAL_DIR="${MANUAL_DIR:-${HOME}/Tutorial/EchoTrace_latest/unavailable_libs}"
[ -f "$MANUAL_DIR/$T/mapping/mapped_method_syscalls.txt" ] && python3 "$REPO/scripts/apply_manual_mappings.py" "$T" --manual-dir "$MANUAL_DIR" --repo "$REPO"
todo=()
while IFS= read -r f; do
    rel=${f#$OUT/}; lib=$(basename "${rel%.txt}")
    r=$SO/$lib/syscalls.txt; fl=$SO/$lib/syspart_failed.txt
    if { [ -s "$r" ] && [ "$r" -nt "$f" ]; } || { [ -e "$fl" ] && [ "$fl" -nt "$f" ]; }; then continue; fi
    todo+=("$rel")
done < <(find "$OUT" \( -name "*.so.txt" -o -name "*.so.[0-9]*.txt" \) -type f | sort)
echo "$(date '+%F %T') $T stage 7 libraries to (re)run: ${#todo[@]}: ${todo[*]}"
[ ${#todo[@]} -gt 0 ] && bash "$REPO/scripts/run_stage7_libs.sh" "$T" "${todo[@]}" > "$WS/stage7_resume.log" 2>&1
# stage 7's second half: the executed binaries, when the run died before finishing them
SB=$REPO/Final_results_JDK8/$T/Dataset_symbolized/BINARIES_$T
if [ -d "$SB" ] && [ "$(ls "$WS/syscalls_BIN_$T" 2>/dev/null | wc -l)" -lt "$(ls "$SB" | wc -l)" ]; then
    echo "$(date '+%F %T') $T stage 7 binaries"
    (cd "$WS" && bash "$WS/scripts/automate_syscall_analysis.sh" --binary-dir "$REPO/Final_results_JDK8/$T/Dataset_symbolized/LIBS_$T" \
        --binaries-dir "$SB" --binaries-only --startfunc-dir "$OUT" --output-dir "$SO" --img-name "$T" --log) > "$WS/stage7_binaries_resume.log" 2>&1
fi
rm -f "$REPO/Final_results_JDK8/$T/.prepared_through"
SKIP_STAGES="6" bash "$REPO/scripts/run_jdk8_target.sh" "$T" 8 > /dev/null 2>&1
echo "$(date '+%F %T') $T done exit=$? $(grep -m1 RESULT= $REPO/Final_results_JDK8/$T/Binary_Analysis/syscalls_output_$T/seccomp_runtime_test.log 2>/dev/null)"
