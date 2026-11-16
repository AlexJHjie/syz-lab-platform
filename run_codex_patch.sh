#!/bin/bash

# 在此填写需要验证的案例 ID。
ids=(
5e2e50e2c145ca06459e9e0900c20eefd1a0877e
bf967d2c5ba62946c61152534c8b84823d848f05
)

log_dir="work/logs"
mkdir -p "$log_dir" || exit 1
results_file="$log_dir/results.tsv"
printf 'id\tstatus\treason\n' > "$results_file" || exit 1
declare -A counts=([SUCCESS]=0 [FAILED]=0 [SKIPPED]=0)

# 由 if 调用：运行失败只返回验证结果，不中断批处理。
run_check() {
    local stage="$1" expected="$2" expected_exit="$3"
    local log_file="$log_dir/${id}.${stage}.log"
    local verdict
    local -a codes
    shift 3

    syzrun run "$case_file" --work-dir work --timeout 30m "$@" 2>&1 | tee "$log_file"
    codes=("${PIPESTATUS[@]}")
    verdict=$(awk '/^verdict: / { v = $2 } END { print v }' "$log_file") || verdict="missing"
    detail="$stage: ${verdict:-missing} (exit=${codes[0]}, log_exit=${codes[1]})"
    [[ "${codes[0]}" -eq "$expected_exit" && "${codes[1]}" -eq 0 && "$verdict" == "$expected" ]]
}

for i in "${!ids[@]}"; do
    id="${ids[$i]}"
    case_file="../KBenchSYZ/${id}.json"
    patch_file="codex_patches/${id}.patch"
    echo "[$((i+1))/${#ids[@]}] Running: $id"

    if [[ ! -f "$case_file" ]]; then
        status=SKIPPED
        detail="metadata_missing"
    elif [[ ! -f "$patch_file" ]]; then
        status=SKIPPED
        detail="patch_missing"
    elif ! run_check unpatched reproduced 0; then
        status=SKIPPED
    elif run_check patched not_reproduced 1 --patch "$patch_file"; then
        status=SUCCESS
    else
        status=FAILED
    fi

    ((counts[$status]+=1))
    printf '%s\t%s\t%s\n' "$id" "$status" "$detail" | tee -a "$results_file" ||
        echo "WARNING: $id result could not be saved; continuing" >&2
done

printf 'Total: %s\nSuccess: %s\nFailed: %s\nSkipped: %s\nResults: %s\n' \
    "${#ids[@]}" "${counts[SUCCESS]}" "${counts[FAILED]}" "${counts[SKIPPED]}" "$results_file"
