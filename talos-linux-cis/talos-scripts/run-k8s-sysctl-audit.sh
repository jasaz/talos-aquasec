#!/bin/sh
# ==============================================================================
# Kubernetes Job Runner — Print 19 CIS Talos Sysctl Checks Directly to Terminal
# ==============================================================================
# Why this wrapper script exists:
#   1. A Kubernetes Job only runs on ONE node by default. This script loops over
#      EVERY node in your Talos cluster (or a single node with `--node`) and pins
#      one temporary Job to each node via `spec.template.spec.nodeName`.
#   2. Instead of making you run `kubectl logs` manually, it waits for each Job
#      to complete, prints all 19 checks straight to your terminal, cleans up the
#      Jobs/Namespace automatically, and exits 1 if any node has a [FAIL].
#
# Usage:
#   ./talos-scripts/run-k8s-sysctl-audit.sh
#   ./talos-scripts/run-k8s-sysctl-audit.sh --node ip-10-0-1-192
#   ./talos-scripts/run-k8s-sysctl-audit.sh --kubeconfig /path/to/kubeconfig
#   ./talos-scripts/run-k8s-sysctl-audit.sh --keep-namespace
#
# Optional Environment Flags (passed into the Job container):
#   ALLOW_LOOSE_RP_FILTER=1   # Allow rp_filter=2 (loose mode) for CNI compatibility
#   SKIP_RP_FILTER=1          # Skip rp_filter (5.2.8) for asymmetric routing clusters
#   JOB_TIMEOUT=90s           # Wait timeout per node Job (default: 90s)
# ==============================================================================

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
JOB_MANIFEST="$SCRIPT_DIR/k8s-cis-sysctl-audit-job.yaml"
KUBECTL_BIN="${KUBECTL_BIN:-kubectl}"
KUBECONFIG_ARG=""
TARGET_NODE=""
KEEP_NAMESPACE=0
JOB_TIMEOUT="${JOB_TIMEOUT:-90s}"
ALLOW_LOOSE_RP_FILTER="${ALLOW_LOOSE_RP_FILTER:-0}"
SKIP_RP_FILTER="${SKIP_RP_FILTER:-0}"
NAMESPACE="talos-cis-audit"

# ------------------------------------------------------------------------------
# CLI Argument Parsing
# ------------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --node)
      shift
      [ $# -gt 0 ] || { printf 'Missing value for --node\n' >&2; exit 2; }
      TARGET_NODE="$1"
      ;;
    --kubeconfig)
      shift
      [ $# -gt 0 ] || { printf 'Missing value for --kubeconfig\n' >&2; exit 2; }
      KUBECONFIG_ARG="$1"
      ;;
    --keep-namespace)
      KEEP_NAMESPACE=1
      ;;
    -h|--help)
      sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
  shift
done

if [ ! -r "$JOB_MANIFEST" ]; then
  printf 'Cannot read Job manifest: %s\n' "$JOB_MANIFEST" >&2
  exit 1
fi

run_kubectl() {
  if [ -n "$KUBECONFIG_ARG" ]; then
    "$KUBECTL_BIN" --kubeconfig="$KUBECONFIG_ARG" "$@"
  else
    "$KUBECTL_BIN" "$@"
  fi
}

# Cleanup temporary Jobs (and Namespace unless --keep-namespace) on exit.
CREATED_JOBS=""
cleanup() {
  for j in $CREATED_JOBS; do
    run_kubectl -n "$NAMESPACE" delete job "$j" --ignore-not-found >/dev/null 2>&1 || true
  done
  if [ "$KEEP_NAMESPACE" = "0" ]; then
    run_kubectl delete namespace "$NAMESPACE" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

# ------------------------------------------------------------------------------
# Step 1: Discover Target Nodes (all nodes unless --node was given)
# ------------------------------------------------------------------------------
if [ -n "$TARGET_NODE" ]; then
  NODES="$TARGET_NODE"
else
  NODES=$(run_kubectl get nodes -o jsonpath='{.items[*].metadata.name}') || {
    printf 'Failed to list Kubernetes nodes via kubectl.\n' >&2
    exit 1
  }
fi

if [ -z "$NODES" ]; then
  printf 'No Kubernetes nodes found.\n' >&2
  exit 1
fi

# ------------------------------------------------------------------------------
# Step 2: Apply Namespace + ConfigMap (all documents BEFORE the Job document)
# ------------------------------------------------------------------------------
# If the older DaemonSet exists in this namespace, remove it cleanly first.
run_kubectl -n "$NAMESPACE" delete ds talos-cis-sysctl-audit --ignore-not-found >/dev/null 2>&1 || true

# Extract Namespace + ConfigMap from k8s-cis-sysctl-audit-job.yaml (stop before `kind: Job`).
awk '
  /^---/ { if (buf != "" && buf !~ /\nkind:[[:space:]]*Job/) print buf; buf=$0; next }
  { buf = (buf == "" ? $0 : buf "\n" $0) }
  END { if (buf != "" && buf !~ /\nkind:[[:space:]]*Job/) print buf }
' "$JOB_MANIFEST" | run_kubectl apply -f - >/dev/null || {
  printf 'Failed to apply Namespace/ConfigMap from %s\n' "$JOB_MANIFEST" >&2
  exit 1
}

# ------------------------------------------------------------------------------
# Step 3: Run One Temporary Job Per Node, Print Output Directly, and Clean Up
# ------------------------------------------------------------------------------
ANY_FAIL=0
RUN_ID=$(date +%s)

for node in $NODES; do
  # Sanitize node name into a valid RFC-1123 Job name suffix (<= 63 chars).
  safe_node=$(printf '%s' "$node" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9-]/-/g' | cut -c1-35)
  job_name="cis-audit-${safe_node}-${RUN_ID}"
  CREATED_JOBS="$CREATED_JOBS $job_name"

  # Render a node-pinned Job YAML from the Job template.
  cat <<EOF | run_kubectl apply -f - >/dev/null
apiVersion: batch/v1
kind: Job
metadata:
  name: $job_name
  namespace: $NAMESPACE
  labels:
    app: talos-cis-sysctl-audit
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 300
  template:
    metadata:
      labels:
        app: talos-cis-sysctl-audit
    spec:
      nodeName: $node
      hostNetwork: true
      dnsPolicy: ClusterFirstWithHostNet
      restartPolicy: Never
      tolerations:
        - operator: Exists
      containers:
        - name: cis-sysctl-audit
          image: busybox:1.36
          command:
            - /bin/sh
            - -c
            - |
              printf '=== Node: %s ===\n' "\$NODE_NAME"
              /bin/sh /scripts/talos-linux-cis-2.0.0-check.sh || true
          env:
            - name: NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
            - name: ALLOW_LOOSE_RP_FILTER
              value: "$ALLOW_LOOSE_RP_FILTER"
            - name: SKIP_RP_FILTER
              value: "$SKIP_RP_FILTER"
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 10m
              memory: 16Mi
            limits:
              cpu: 50m
              memory: 32Mi
          volumeMounts:
            - name: audit-script
              mountPath: /scripts
              readOnly: true
      volumes:
        - name: audit-script
          configMap:
            name: talos-cis-sysctl-audit-script
            defaultMode: 0555
EOF

  if ! run_kubectl -n "$NAMESPACE" wait --for=condition=complete "job/$job_name" --timeout="$JOB_TIMEOUT" >/dev/null; then
    printf '[FAIL] Job %s on node %s did not complete within %s\n' "$job_name" "$node" "$JOB_TIMEOUT" >&2
    ANY_FAIL=1
    continue
  fi

  # Fetch and print the complete Job output directly to stdout (no manual `kubectl logs` needed).
  OUT=$(run_kubectl -n "$NAMESPACE" logs "job/$job_name")
  printf '%s\n\n' "$OUT"

  # Flag overall exit code 1 if any [FAIL] line appeared for this node.
  if printf '%s\n' "$OUT" | grep -q '^\[FAIL\]'; then
    ANY_FAIL=1
  fi

  # Delete the finished Job immediately for this node.
  run_kubectl -n "$NAMESPACE" delete job "$job_name" --ignore-not-found >/dev/null 2>&1 || true
done

if [ "$ANY_FAIL" -ne 0 ]; then
  exit 1
fi
exit 0
