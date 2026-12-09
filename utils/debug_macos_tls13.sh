#!/usr/bin/env bash

# Compare both OpenSSL selections against one IP and retain TLS 1.3 evidence.
set -u

DEBUG_OUTPUT=${DEBUG_OUTPUT:-"$PWD/macos-tls13-debug"}
DEBUG_IP=${DEBUG_IP:-$(dig +short A google.com | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print; exit}')}
DEBUG_HOMEBREW_OPENSSL=${DEBUG_HOMEBREW_OPENSSL:-/opt/homebrew/bin/openssl.NOPE}
DEBUG_SYSTEM_OPENSSL=${DEBUG_SYSTEM_OPENSSL:-/usr/bin/openssl}
DEBUG_STATUS=0

[[ -n $DEBUG_IP ]] || { echo "No Google IPv4 address found" >&2; exit 1; }
mkdir -p "$DEBUG_OUTPUT" || exit 1
DEBUG_OUTPUT=$(cd "$DEBUG_OUTPUT" && pwd) || exit 1
{
     git rev-parse HEAD
     uname -a
     bash --version
     echo "Target: google.com ($DEBUG_IP)"
     "$DEBUG_HOMEBREW_OPENSSL" version -a
     "$DEBUG_SYSTEM_OPENSSL" version -a
} > "$DEBUG_OUTPUT/environment.txt" 2>&1

run_scan() {
     local label="$1" openssl="$2" mode="$3" status=0 debug_dir=""
     local output="$DEBUG_OUTPUT/$label-$mode"
     local checks=(--protocols)
     if [[ $mode == full ]]; then
          checks+=(--std --server-preference --fs --header --vulnerable --phone-out --client-simulation)
     fi
     mkdir -p "$output" || return 1
     (
          printf 'Command: '
          printf '%q ' ./testssl.sh "${checks[@]}" --ids-friendly -q --color 0 --debug 2 \
               --ip="$DEBUG_IP" --openssl="$openssl" --csvfile "$output/report.csv" google.com
          printf '\n'
     ) > "$output/command.txt"
     ./testssl.sh "${checks[@]}" --ids-friendly -q --color 0 --debug 2 \
          --ip="$DEBUG_IP" --openssl="$openssl" --csvfile "$output/report.csv" google.com \
          > "$output/stdout.log" 2> "$output/stderr.log" || status=$?
     echo "$status" > "$output/exit-status.txt"
     # The scanner keeps its own temporary directory when debugging is enabled.
     while IFS= read -r debug_dir; do
          [[ -d $debug_dir ]] && cp -R "$debug_dir" "$output/"
     done < <(sed -n 's/^.*see files in \(\/tmp\/testssl\.[[:alnum:]]*\).*$/\1/p' "$output/stdout.log")
     echo "$label $mode: exit $status"
     if [[ -f $output/report.csv ]]; then
          grep '"TLS1_3"' "$output/report.csv" || true
     fi
     [[ $status -eq 0 ]] || DEBUG_STATUS=1
     return 0
}

for DEBUG_MODE in protocols full; do
     run_scan homebrew "$DEBUG_HOMEBREW_OPENSSL" "$DEBUG_MODE" || DEBUG_STATUS=1
     run_scan system "$DEBUG_SYSTEM_OPENSSL" "$DEBUG_MODE" || DEBUG_STATUS=1
done
exit "$DEBUG_STATUS"
