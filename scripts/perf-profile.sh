#!/usr/bin/env bash
set -euo pipefail

# Runs FingerprintCapacityProfileTest across dedicated CPU/RAM profiles
# Usage: ./scripts/perf-profile.sh [counts]
# Example: ./scripts/perf-profile.sh 250,500,1000,2500

COUNTS="${1:-250,500,1000,2500}"
LOG_DIR="workdir/perf-profiles"
mkdir -p "$LOG_DIR"

PROFILES=(
  "small:1:512m"
  "medium:2:1g"
  "large:4:2g"
)

echo "=== GreatNetworkManager Capacity & Resource Profile Benchmark ==="
echo "NE tiers: $COUNTS"
echo ""

for entry in "${PROFILES[@]}"; do
  IFS=':' read -r name cpus heap <<<"$entry"
  log_file="$LOG_DIR/${name}.log"
  xml_out="$LOG_DIR/${name}.xml"
  rm -f "$xml_out"
  echo ">>> Running profile '$name' (cpus=$cpus, maxHeap=$heap)..."
  ./gradlew :gnm-app:test \
    -PincludePerf \
    -PperfMaxCpus="$cpus" \
    -PperfMaxHeap="$heap" \
    -Dgnm.perf.counts="$COUNTS" \
    --tests "*FingerprintCapacityProfileTest" \
    --rerun-tasks >"$log_file" 2>&1 || {
      echo "Profile '$name' failed (see $log_file)"
    }
  src_xml="gnm-app/build/test-results/test/TEST-com.gnm.fingerprint.FingerprintCapacityProfileTest.xml"
  if [[ -f "$src_xml" ]]; then
    cp "$src_xml" "$xml_out"
  fi
done

echo ""
echo "| Profile | CPUs | Max Heap (MB) | NE Count | Used Heap (MB) | Burst (ms) | Throughput | Eval (ms) | Drops |"
echo "|---|---:|---:|---:|---:|---:|---:|---:|---:|"

for entry in "${PROFILES[@]}"; do
  IFS=':' read -r name cpus heap <<<"$entry"
  xml_out="$LOG_DIR/${name}.xml"
  if [[ ! -f "$xml_out" ]]; then
    continue
  fi
  grep -o 'PROFILE_RESULT [^<"]*' "$xml_out" 2>/dev/null | while read -r line; do
    ne=$(echo "$line" | sed -n 's/.*neCount=\([0-9]*\).*/\1/p')
    hmax=$(echo "$line" | sed -n 's/.*heapMaxMb=\([0-9]*\).*/\1/p')
    hused=$(echo "$line" | sed -n 's/.*heapUsedMb=\([0-9]*\).*/\1/p')
    bms=$(echo "$line" | sed -n 's/.*burstMs=\([0-9]*\).*/\1/p')
    tput=$(echo "$line" | sed -n 's/.*throughput=\([^ ]*\).*/\1/p')
    ems=$(echo "$line" | sed -n 's/.*evalMs=\([0-9]*\).*/\1/p')
    drops=$(echo "$line" | sed -n 's/.*drops=\([0-9]*\).*/\1/p')
    echo "| $name | $cpus | $hmax | $ne | $hused | $bms | $tput | $ems | $drops |"
  done
done
