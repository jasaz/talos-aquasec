#!/bin/sh
# ==============================================================================
# CIS Talos Linux Benchmark v2.0.0 — Audit Script for the 12 Talos-API Controls
# ==============================================================================
# Source of truth: CIS_Talos_Linux_Benchmark_v2.0.0.pdf
#
# Why this script is separate from `k8s-cis-sysctl-audit-job.yaml`:
#   Out of the 21 recommendations in CIS_Talos_Linux_Benchmark_v2.0.0.pdf:
#     - 9 recommendations (5.1.1 & 5.2.1-5.2.8 -> 19 sysctl checks) are audited
#       on-node via `k8s-cis-sysctl-audit-job.yaml` (`run-k8s-sysctl-audit.sh`).
#     - The remaining 12 recommendations (listed below) inspect Talos OS state,
#       disk encryption, NTP, Kubernetes API admission, Talos RBAC, Ingress
#       Firewall, KubeSpan, and Remote Logging via the Talos gRPC API (`talosctl`),
#       using mTLS client certificates (`talosconfig`).
#
# Controls Covered (12):
#   1.1.1   Install Talos with SecureBoot enabled (Level 2, Automated)
#   1.2.1   Encrypt System Disks with KMS or TPM methods (Level 1, Automated)
#   1.3     Ensure updated software is installed (Level 1, Manual)
#   2.1     Ensure NTP is configured (>= 2 servers, synced) (Level 1, Automated)
#   3.1     Ensure control plane scheduling is disabled (Level 1, Automated)
#   3.2     Ensure Pod Security Standards policy is restricted (Level 1, Automated)
#   4.1     Ensure RBAC is enabled (Level 1, Automated)
#   5.3.1.1 Apply an appropriate control plane firewall policy (Level 2, Manual)
#   5.3.2.1 Apply an appropriate worker node firewall policy (Level 2, Manual)
#   5.4.1   Enable KubeSpan where network level encryption is required (Level 1, Manual)
#   6.1.1   Ensure kernel logging is configured to send logs to a remote service (Level 1, Automated)
#   6.2.1   Ensure service logging is configured (Level 1, Automated)
#
# Usage:
#   export TALOSCONFIG=/path/to/talosconfig
#   ./talos-cis-12-controls-audit.sh --nodes <NODE_IP>
#   ./talos-cis-12-controls-audit.sh --nodes <NODE_IP> --talosconfig /path/to/talosconfig
#
# Optional Environment Flags (for tailoring Level 2 / conditional / manual rules):
#   EXPECTED_TALOS_VERSION=""     # e.g. "v1.13.12" to strictly enforce control 1.3
#   REQUIRE_SECUREBOOT=1          # Set to 0 to treat 1.1.1 (Level 2) as [INFO]
#   REQUIRE_INGRESS_FIREWALL=1    # Set to 0 to treat 5.3.1.1/5.3.2.1 (Level 2) as [INFO]
#   REQUIRE_KUBESPAN=1            # Set to 0 if KubeSpan (5.4.1) is not needed (e.g. single-node/VPC)
#   STRICT_MANUAL=0               # Set to 1 to fail 1.3 if EXPECTED_TALOS_VERSION is empty
#
# Exit Codes:
#   0 = All enforced controls passed (INFO/manual/not-applicable-for-role do not fail)
#   1 = One or more controls failed (or talosctl/API unreachable)
#   2 = Invalid CLI arguments
# ==============================================================================

# Treat unset variables as errors so typos fail loudly instead of silently.
set -u

# ------------------------------------------------------------------------------
# Configuration Defaults (overridable via env vars or CLI flags)
# ------------------------------------------------------------------------------
TALOSCTL_BIN="${TALOSCTL_BIN:-talosctl}"
TALOS_NODE="${TALOS_NODE:-127.0.0.1}"
TALOSCONFIG_PATH="${TALOSCONFIG:-}"
EXPECTED_TALOS_VERSION="${EXPECTED_TALOS_VERSION:-}"
REQUIRE_SECUREBOOT="${REQUIRE_SECUREBOOT:-1}"
REQUIRE_INGRESS_FIREWALL="${REQUIRE_INGRESS_FIREWALL:-1}"
REQUIRE_KUBESPAN="${REQUIRE_KUBESPAN:-1}"
STRICT_MANUAL="${STRICT_MANUAL:-0}"

# ------------------------------------------------------------------------------
# CLI Argument Parsing
# ------------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    -n|--nodes)
      shift
      [ $# -gt 0 ] || { printf 'Missing value for --nodes\n' >&2; exit 2; }
      TALOS_NODE="$1"
      ;;
    --talosconfig)
      shift
      [ $# -gt 0 ] || { printf 'Missing value for --talosconfig\n' >&2; exit 2; }
      TALOSCONFIG_PATH="$1"
      ;;
    -h|--help)
      # Print the header comment block (lines 2-46) as help text.
      sed -n '2,46p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
  shift
done

# Auto-detect mounted talosconfig inside containers if TALOSCONFIG is unset.
if [ -z "$TALOSCONFIG_PATH" ] && [ -r /etc/talos/talosconfig ]; then
  TALOSCONFIG_PATH="/etc/talos/talosconfig"
fi

# Ensure `talosctl` exists before running any checks.
if ! command -v "$TALOSCTL_BIN" >/dev/null 2>&1; then
  printf '[FAIL] talosctl binary not found in PATH (%s). Mount talosctl or run from management host.\n' "$TALOSCTL_BIN"
  exit 1
fi

# ------------------------------------------------------------------------------
# Wrapper Helpers for `talosctl` & Output Formatting
# ------------------------------------------------------------------------------
# Runs a node-targeted `talosctl --nodes <IP> ...` command, passing --talosconfig
# if specified (otherwise talosctl reads $TALOSCONFIG or ~/.talos/config).
run_talosctl() {
  if [ -n "$TALOSCONFIG_PATH" ]; then
    "$TALOSCTL_BIN" --talosconfig "$TALOSCONFIG_PATH" --nodes "$TALOS_NODE" "$@" 2>&1
  else
    "$TALOSCTL_BIN" --nodes "$TALOS_NODE" "$@" 2>&1
  fi
}

# Runs a client-level `talosctl` command that does not accept `--nodes` (e.g. `config info`).
run_talosctl_global() {
  if [ -n "$TALOSCONFIG_PATH" ]; then
    "$TALOSCTL_BIN" --talosconfig "$TALOSCONFIG_PATH" "$@" 2>&1
  else
    "$TALOSCTL_BIN" "$@" 2>&1
  fi
}

PASSED=0
FAILED=0
INFO=0

pass() {
  printf '[PASS] %s - %s\n' "$1" "$2"
  PASSED=$((PASSED + 1))
}

fail() {
  printf '[FAIL] %s - %s\n' "$1" "$2"
  FAILED=$((FAILED + 1))
}

info() {
  printf '[INFO] %s - %s\n' "$1" "$2"
  INFO=$((INFO + 1))
}

# ------------------------------------------------------------------------------
# Pre-Flight: Detect Target Node Role (`controlplane` vs `worker`)
# ------------------------------------------------------------------------------
# Some controls (3.1, 3.2, 5.3.1.1) apply ONLY to controlplane nodes, while
# 5.3.2.1 applies ONLY to worker nodes. Querying `machinetypes` avoids false failures.
# Example output of `talosctl get machinetypes -o yaml`:
#   metadata: ...
#   spec: controlplane   # or: worker
MACHINETYPE_OUT=$(run_talosctl get machinetypes -o yaml) || {
  printf '[FAIL] Unable to query Talos API on node %s: %s\n' "$TALOS_NODE" "$MACHINETYPE_OUT"
  exit 1
}
NODE_ROLE=$(printf '%s\n' "$MACHINETYPE_OUT" | awk '/^[[:space:]]*spec:/ {print $2; exit}' | tr -d '\r')
[ -n "$NODE_ROLE" ] || NODE_ROLE="unknown"
printf 'Auditing Talos node %s (role: %s) against 12 CIS Talos v2.0.0 API controls...\n\n' "$TALOS_NODE" "$NODE_ROLE"

# Fetch `machineconfig v1alpha1` once and cache it in $MC_OUT for reuse across
# controls 3.1, 5.3.1.1, 5.3.2.1, 6.1.1, and 6.2.1 (reduces Talos API calls).
MC_OUT=$(run_talosctl get machineconfig v1alpha1 -o yaml)
MC_RC=$?

# ==============================================================================
# 1.1.1 Install Talos with SecureBoot enabled (Level 2, Automated)
# ==============================================================================
# PDF Audit: `talosctl --nodes <IP> get securitystate`
# Checks `spec.secureBoot: true` in the node's runtime SecurityState resource.
SEC_OUT=$(run_talosctl get securitystate -o yaml)
if [ $? -eq 0 ] && printf '%s\n' "$SEC_OUT" | grep -Eq '^[[:space:]]*secureBoot:[[:space:]]*true([[:space:]]|$)'; then
  pass "1.1.1" "Install Talos with SecureBoot enabled (secureBoot: true)"
else
  if [ "$REQUIRE_SECUREBOOT" = "1" ]; then
    fail "1.1.1" "SecureBoot is not enabled (spec.secureBoot != true)"
  else
    info "1.1.1" "SecureBoot is not enabled (REQUIRE_SECUREBOOT=0)"
  fi
fi

# ==============================================================================
# 1.2.1 Encrypt System Disks with KMS or TPM methods (Level 1, Automated)
# ==============================================================================
# PDF Audit:
#   `talosctl --nodes <IP> get volumestatus STATE -o yaml`
#   `talosctl --nodes <IP> get volumestatus EPHEMERAL -o yaml`
# Both STATE (secrets/PKI) and EPHEMERAL (workload/containerd data) must show:
#   encryptionProvider: luks2
#   configuredEncryptionKeys: [tpm] or [kms]  (note: `static` / `nodeID` alone do not qualify)
check_volume_enc() {
  vol="$1"
  v_out=$(run_talosctl get volumestatus "$vol" -o yaml) || return 1
  printf '%s\n' "$v_out" | grep -Eq '^[[:space:]]*encryptionProvider:[[:space:]]*luks2([[:space:]]|$)' || return 1
  # Parse YAML list (`- tpm` / `- kms`) or inline list (`configuredEncryptionKeys: [tpm]`).
  printf '%s\n' "$v_out" | awk '
    /configuredEncryptionKeys:.*(tpm|kms)/ {found=1; exit}
    /configuredEncryptionKeys:/ {in_keys=1; next}
    in_keys && /^[[:space:]]*-[[:space:]]*(tpm|kms)([[:space:]]|$)/ {found=1; exit}
    in_keys && /^[[:space:]]*[a-zA-Z0-9_]+:/ {in_keys=0}
    END {exit(found ? 0 : 1)}
  '
}

STATE_OK=0
EPHEMERAL_OK=0
check_volume_enc "STATE" && STATE_OK=1
check_volume_enc "EPHEMERAL" && EPHEMERAL_OK=1

if [ "$STATE_OK" = "1" ] && [ "$EPHEMERAL_OK" = "1" ]; then
  pass "1.2.1" "STATE and EPHEMERAL partitions encrypted with luks2 (tpm/kms)"
else
  fail "1.2.1" "Disk encryption missing/incomplete (STATE_OK=$STATE_OK, EPHEMERAL_OK=$EPHEMERAL_OK; requires luks2 + tpm/kms)"
fi

# ==============================================================================
# 1.3 Ensure updated software is installed (Level 1, Manual)
# ==============================================================================
# PDF Audit: `talosctl version` compared with latest stable release on GitHub.
# Extracts the `Tag:` field under `Server:`. If $EXPECTED_TALOS_VERSION is set,
# enforces an exact match; otherwise logs the running version as [INFO].
VER_OUT=$(run_talosctl version --short 2>/dev/null || run_talosctl version)
SERVER_TAG=$(printf '%s\n' "$VER_OUT" | awk '/Server:/ {s=1; next} s && /Tag:/ {print $2; exit}' | tr -d '\r')
[ -n "$SERVER_TAG" ] || SERVER_TAG=$(printf '%s\n' "$VER_OUT" | awk '/Tag:/ {print $2}' | tail -n 1 | tr -d '\r')

if [ -n "$EXPECTED_TALOS_VERSION" ]; then
  if [ "$SERVER_TAG" = "$EXPECTED_TALOS_VERSION" ]; then
    pass "1.3" "Installed Talos version ($SERVER_TAG) matches EXPECTED_TALOS_VERSION ($EXPECTED_TALOS_VERSION)"
  else
    fail "1.3" "Installed Talos version ($SERVER_TAG) does not match EXPECTED_TALOS_VERSION ($EXPECTED_TALOS_VERSION)"
  fi
elif [ "$STRICT_MANUAL" = "1" ]; then
  fail "1.3" "Manual check: installed version is '${SERVER_TAG:-unknown}', set EXPECTED_TALOS_VERSION to validate automatically"
else
  info "1.3" "Manual check: installed Talos version is '${SERVER_TAG:-unknown}' (compare against latest stable release)"
fi

# ==============================================================================
# 2.1 Ensure NTP is configured (Level 1, Automated)
# ==============================================================================
# PDF Audit:
#   `talosctl get timeserver --nodes <IP> -o yaml` -> at least 2 timeServers
#   `talosctl get timestatus --nodes <IP> -o yaml` -> synced: true
# Note: By default Talos ships with only 1 server (`time.cloudflare.com`), so
# default clusters fail 2.1 unless >= 2 NTP servers are configured.
TS_SRV_OUT=$(run_talosctl get timeserver -o yaml)
TS_SRV_RC=$?
TS_STAT_OUT=$(run_talosctl get timestatus -o yaml)
TS_STAT_RC=$?

NTP_COUNT=0
if [ "$TS_SRV_RC" -eq 0 ]; then
  # Count list items (`- <server>`) inside `spec.timeServers:`.
  NTP_COUNT=$(printf '%s\n' "$TS_SRV_OUT" | awk '
    /timeServers:/ {in_ts=1; next}
    in_ts && /^[[:space:]]*-[[:space:]]*[^[:space:]]+/ {count++; next}
    in_ts && /^[[:space:]]*[a-zA-Z0-9_]+:/ {in_ts=0}
    END {print count+0}
  ')
fi
NTP_SYNCED=0
if [ "$TS_STAT_RC" -eq 0 ] && printf '%s\n' "$TS_STAT_OUT" | grep -Eq '^[[:space:]]*synced:[[:space:]]*true([[:space:]]|$)'; then
  NTP_SYNCED=1
fi

if [ "$NTP_COUNT" -ge 2 ] && [ "$NTP_SYNCED" = "1" ]; then
  pass "2.1" "NTP configured with $NTP_COUNT time servers and synced: true"
else
  fail "2.1" "NTP check failed (configured timeServers=$NTP_COUNT, required >=2; synced=$NTP_SYNCED)"
fi

# ==============================================================================
# 3.1 Ensure control plane scheduling is disabled (Level 1, Automated)
# ==============================================================================
# PDF Audit: Checks `.cluster.allowSchedulingOnControlPlanes` in machineconfig.
# Per PDF p. 31: if absent (empty) or `false`, control plane scheduling is disabled.
if [ "$NODE_ROLE" = "controlplane" ]; then
  if [ "$MC_RC" -eq 0 ]; then
    ALLOW_SCHED=$(printf '%s\n' "$MC_OUT" | awk '/allowSchedulingOnControlPlanes:/ {print $2; exit}' | tr -d '\r')
    if [ -z "$ALLOW_SCHED" ] || [ "$ALLOW_SCHED" = "false" ]; then
      pass "3.1" "Control plane scheduling is disabled (allowSchedulingOnControlPlanes=${ALLOW_SCHED:-false/default})"
    else
      fail "3.1" "Control plane scheduling is enabled (allowSchedulingOnControlPlanes=$ALLOW_SCHED)"
    fi
  else
    fail "3.1" "Unable to read machineconfig for control plane scheduling check"
  fi
else
  info "3.1" "Not applicable on worker node (control plane check)"
fi

# ==============================================================================
# 3.2 Ensure Pod Security Standards policy is restricted (Level 1, Automated)
# ==============================================================================
# PDF Audit: `talosctl --nodes <IP> get admissioncontrolconfigs -o yaml`
# Talos defaults `PodSecurity` admission enforcement to `baseline`.
# CIS Talos 3.2 recommends `enforce: restricted` (evaluated on controlplanes).
if [ "$NODE_ROLE" = "controlplane" ]; then
  ADM_OUT=$(run_talosctl get admissioncontrolconfigs -o yaml)
  if [ $? -eq 0 ] && printf '%s\n' "$ADM_OUT" | awk '
    /name:[[:space:]]*PodSecurity/ {in_ps=1; next}
    in_ps && /name:[[:space:]]*[a-zA-Z0-9_-]+/ {in_ps=0}
    in_ps && /enforce:[[:space:]]*restricted([[:space:]]|$)/ {found=1; exit}
    END {exit(found ? 0 : 1)}
  '; then
    pass "3.2" "Pod Security Standards enforcement policy is set to 'restricted'"
  else
    fail "3.2" "Pod Security Standards enforcement policy is not set to 'restricted' (default is 'baseline')"
  fi
else
  info "3.2" "Not applicable on worker node (control plane check)"
fi

# ==============================================================================
# 4.1 Ensure RBAC is enabled (Level 1, Automated)
# ==============================================================================
# PDF Audit: `talosctl config info` -> verifies `Roles:` lists an `os:*` role.
# Note: In Talos, API RBAC is locked to enabled and encoded in mTLS client certs.
CFG_INFO=$(run_talosctl_global config info)
if [ $? -eq 0 ] && printf '%s\n' "$CFG_INFO" | grep -Eq '^[[:space:]]*Roles:[[:space:]]*os:'; then
  ROLES_VAL=$(printf '%s\n' "$CFG_INFO" | awk '/^[[:space:]]*Roles:/ {$1=""; sub(/^[[:space:]]+/, ""); print; exit}' | tr -d '\r')
  pass "4.1" "Talos API RBAC is active (authenticated roles: $ROLES_VAL)"
else
  fail "4.1" "Unable to verify Talos API RBAC roles via 'talosctl config info'"
fi

# ==============================================================================
# 5.3.1.1 (Control Plane) & 5.3.2.1 (Worker) Ingress Firewall (Level 2, Manual)
# ==============================================================================
# PDF Audit: Checks machineconfig for `kind: NetworkDefaultActionConfig` with
# `ingress: block` (default-deny) plus `kind: NetworkRuleConfig` allow rules.
check_ingress_fw() {
  [ "$MC_RC" -eq 0 ] || return 1
  printf '%s\n' "$MC_OUT" | grep -Eq 'NetworkDefaultActionConfig' || return 1
  printf '%s\n' "$MC_OUT" | grep -Eq 'ingress:[[:space:]]*block([[:space:]]|$)' || return 1
  printf '%s\n' "$MC_OUT" | grep -Eq 'NetworkRuleConfig' || return 1
}

if [ "$NODE_ROLE" = "controlplane" ]; then
  if check_ingress_fw; then
    pass "5.3.1.1" "Control plane Ingress Firewall configured (NetworkDefaultActionConfig ingress: block + NetworkRuleConfig)"
  elif [ "$REQUIRE_INGRESS_FIREWALL" = "1" ]; then
    fail "5.3.1.1" "Control plane Ingress Firewall not configured (missing NetworkDefaultActionConfig ingress: block / NetworkRuleConfig)"
  else
    info "5.3.1.1" "Control plane Ingress Firewall not configured (REQUIRE_INGRESS_FIREWALL=0)"
  fi
  info "5.3.2.1" "Not applicable on controlplane node (worker node check)"
elif [ "$NODE_ROLE" = "worker" ]; then
  info "5.3.1.1" "Not applicable on worker node (control plane check)"
  if check_ingress_fw; then
    pass "5.3.2.1" "Worker node Ingress Firewall configured (NetworkDefaultActionConfig ingress: block + NetworkRuleConfig)"
  elif [ "$REQUIRE_INGRESS_FIREWALL" = "1" ]; then
    fail "5.3.2.1" "Worker node Ingress Firewall not configured (missing NetworkDefaultActionConfig ingress: block / NetworkRuleConfig)"
  else
    info "5.3.2.1" "Worker node Ingress Firewall not configured (REQUIRE_INGRESS_FIREWALL=0)"
  fi
else
  fail "5.3.1.1" "Unknown node role ($NODE_ROLE)"
  fail "5.3.2.1" "Unknown node role ($NODE_ROLE)"
fi

# ==============================================================================
# 5.4.1 Enable KubeSpan where network level encryption is required (Level 1, Manual)
# ==============================================================================
# PDF Audit: `talosctl get kubespanidentities --nodes <IP>`
# When KubeSpan (WireGuard node-to-node mesh) is enabled, the node exposes a
# `KubeSpanIdentity` resource containing an IPv6 ULA `address` and `publicKey`.
KS_OUT=$(run_talosctl get kubespanidentities -o yaml)
if [ $? -eq 0 ] && printf '%s\n' "$KS_OUT" | grep -Eq '^[[:space:]]*publicKey:[[:space:]]*[^[:space:]]+'; then
  pass "5.4.1" "KubeSpan is enabled (KubeSpanIdentity publicKey present)"
elif [ "$REQUIRE_KUBESPAN" = "1" ]; then
  fail "5.4.1" "KubeSpan is not enabled (no KubeSpanIdentity found)"
else
  info "5.4.1" "KubeSpan is not enabled (REQUIRE_KUBESPAN=0)"
fi

# ==============================================================================
# 6.1.1 Ensure kernel logging sends logs to a remote service (Level 1, Automated)
# ==============================================================================
# PDF Audit: Accepts either:
#   1. Dynamic `kind: KmsgLogConfig` document with `url: tcp://...` or `udp://...`
#   2. Kernel boot arg `talos.logging.kernel=...` visible in `talosctl get cmdline`
KMSG_OK=0
if [ "$MC_RC" -eq 0 ] && printf '%s\n' "$MC_OUT" | awk '
  /kind:[[:space:]]*KmsgLogConfig/ {in_kmsg=1; next}
  in_kmsg && (/^---/ || /kind:[[:space:]]*[a-zA-Z0-9]+/) {in_kmsg=0}
  in_kmsg && /url:[[:space:]]*["'\'']?(tcp|udp):\/\/[^[:space:]"'\'']+/ {found=1; exit}
  END {exit(found ? 0 : 1)}
'; then
  KMSG_OK=1
fi
if [ "$KMSG_OK" = "0" ]; then
  CMDLINE_OUT=$(run_talosctl get cmdline -o yaml)
  if [ $? -eq 0 ] && printf '%s\n' "$CMDLINE_OUT" | grep -Eq 'talos\.logging\.kernel=[^[:space:]]+'; then
    KMSG_OK=1
  fi
fi

if [ "$KMSG_OK" = "1" ]; then
  pass "6.1.1" "Remote kernel logging configured (KmsgLogConfig or talos.logging.kernel)"
else
  fail "6.1.1" "Remote kernel logging not configured (no KmsgLogConfig or talos.logging.kernel)"
fi

# ==============================================================================
# 6.2.1 Ensure service logging is configured (Level 1, Automated)
# ==============================================================================
# PDF Audit: Checks `.spec.machine.logging.destinations` in machineconfig for
# at least one remote `endpoint: tcp://...` or `udp://...`.
SVC_LOG_OK=0
if [ "$MC_RC" -eq 0 ] && printf '%s\n' "$MC_OUT" | awk '
  /^[[:space:]]*logging:[[:space:]]*$/ {in_log=1; next}
  in_log && /^[[:space:]]*destinations:[[:space:]]*$/ {in_dest=1; next}
  in_dest && /^[[:space:]]*-[[:space:]]*endpoint:[[:space:]]*["'\'']?(tcp|udp):\/\/[^[:space:]"'\'']+/ {found=1; exit}
  in_dest && /endpoint:[[:space:]]*["'\'']?(tcp|udp):\/\/[^[:space:]"'\'']+/ {found=1; exit}
  in_log && (/^---/ || /^[[:space:]]{0,2}(cluster|version):/) {in_log=0; in_dest=0}
  END {exit(found ? 0 : 1)}
'; then
  SVC_LOG_OK=1
fi

if [ "$SVC_LOG_OK" = "1" ]; then
  pass "6.2.1" "Remote service logging configured (machine.logging.destinations)"
else
  fail "6.2.1" "Remote service logging not configured (missing machine.logging.destinations)"
fi

# ------------------------------------------------------------------------------
# Final Summary & Exit Status
# ------------------------------------------------------------------------------
printf '\nSummary: %d passed, %d failed, %d info/manual/na (out of 12 CIS Talos v2.0.0 API controls)\n' "$PASSED" "$FAILED" "$INFO"

if [ "$FAILED" -gt 0 ]; then
  exit 1
fi
exit 0
