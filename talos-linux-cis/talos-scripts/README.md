# `talos-scripts` — CIS Talos Linux Benchmark v2.0.0 Hardening & Audit Toolkit

This folder contains the operational files used to harden Talos Linux nodes and audit **all 21 recommendations** from [CIS_Talos_Linux_Benchmark_v2.0.0.pdf](../CIS_Talos_Linux_Benchmark_v2.0.0.pdf) (covering both the **9 kernel `sysctl` recommendations = 19 checks** and the **12 Talos-API / Kubernetes recommendations**).

---

## Why These Files Exist

Host-based Linux CIS scanners (such as `linux-bench` / `bench-common`) execute shell commands against the host root filesystem. Because Talos Linux is an immutable SquashFS OS with **no `/bin/sh` and no `sysctl` binary**, standard host-level Linux CIS checks cannot run directly on Talos. Instead, these files split the full 21-control CIS Talos v2.0.0 benchmark cleanly:

| File | Purpose | CIS Talos v2.0.0 Controls Covered | Where It Runs |
| :--- | :--- | :--- | :--- |
| **[run-k8s-sysctl-audit.sh](run-k8s-sysctl-audit.sh)** | Runs the audit Job across every node, prints all 19 checks straight to your terminal, and cleans up | **9 recommendations (`19` checks):** `5.1.1`, `5.2.1`–`5.2.8` | From your Mac / bastion / CI via `kubectl` |
| **[k8s-cis-sysctl-audit-job.yaml](k8s-cis-sysctl-audit-job.yaml)** | Kubernetes `Namespace` + `ConfigMap` + `Job` template used by `run-k8s-sysctl-audit.sh` (or standalone) | **9 recommendations (`19` checks):** `5.1.1`, `5.2.1`–`5.2.8` | Inside Kubernetes (`Job`, `busybox:1.36`, `hostNetwork: true`) |
| **[cis-sysctl-config.yaml](cis-sysctl-config.yaml)** | Declaratively hardens Talos kernel network parameters (`machine.sysctls`) | Remediates the **9 recommendations (`19` checks):** `5.1.1`, `5.2.1`–`5.2.8` | Applied to Talos nodes via `talosctl patch machineconfig` |
| **[talos-cis-12-controls-audit.sh](talos-cis-12-controls-audit.sh)** | Audits Talos OS, boot, disk encryption, NTP, K8s, RBAC, firewall & logging | **12 recommendations:** `1.1.1`, `1.2.1`, `1.3`, `2.1`, `3.1`, `3.2`, `4.1`, `5.3.1.1`, `5.3.2.1`, `5.4.1`, `6.1.1`, `6.2.1` | From your Mac / bastion / CI using `talosctl` + `talosconfig` |

---

## File-by-File Walkthrough

### 1. [run-k8s-sysctl-audit.sh](run-k8s-sysctl-audit.sh) & [k8s-cis-sysctl-audit-job.yaml](k8s-cis-sysctl-audit-job.yaml) — On-Node Kernel Sysctl Audit (`19` Checks)
`k8s-cis-sysctl-audit-job.yaml` defines **3 Kubernetes resources** (`Namespace`, `ConfigMap`, and `Job`), and `run-k8s-sysctl-audit.sh` automates running the `Job` across every node and printing all 19 checks directly to your terminal:
1. **`Namespace` (`talos-cis-audit`):** Labeled `pod-security.kubernetes.io/enforce: privileged` because Talos's default `baseline` (and CIS `3.2` `restricted`) Pod Security Standards block `hostNetwork: true` in regular namespaces.
2. **`ConfigMap` (`talos-cis-sysctl-audit-script`):** Holds a pure POSIX `/bin/sh` script that converts dot-notation keys (e.g., `net.ipv4.tcp_syncookies`) into `/proc/sys/net/ipv4/tcp_syncookies` paths and reads them with `cat` (no `sysctl` binary required).
3. **`Job` (`talos-cis-sysctl-audit`):**
   * Uses `hostNetwork: true` so `/proc/sys/net/*` inside the pod reflects the **Talos node** (not an isolated pod netns).
   * Uses `tolerations: [{operator: Exists}]` so it schedules on **both control plane and worker nodes**.
   * Runs `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, and `capabilities.drop: [ALL]`, then exits cleanly (`restartPolicy: Never`, `backoffLimit: 0`) so no pods stay lingering on your nodes.

#### Commands to Run (Prints All 19 Checks Directly — No `kubectl logs` Needed)
```bash
# Run across ALL Talos nodes, print every check to stdout, and auto-clean up:
./run-k8s-sysctl-audit.sh

# Or target a single node / pass a specific kubeconfig:
./run-k8s-sysctl-audit.sh --node <NODE_NAME>
./run-k8s-sysctl-audit.sh --kubeconfig /path/to/kubeconfig
```

*(If you ever run `kubectl apply -f k8s-cis-sysctl-audit-job.yaml` manually on a single node, inspect it with `kubectl -n talos-cis-audit logs job/talos-cis-sysctl-audit` and remove with `kubectl delete -f k8s-cis-sysctl-audit-job.yaml`.)*

#### Optional Environment Overrides
* `ALLOW_LOOSE_RP_FILTER=1` — accepts `rp_filter=2` (loose mode) for `3.2.7.a/b` (`Talos 5.2.8`) if required by your CNI.
* `SKIP_RP_FILTER=1` — marks `3.2.7.a/b` (`Talos 5.2.8`) as `[INFO]` in clusters with asymmetrical / BGP / OSPF routing.

---

### 2. [cis-sysctl-config.yaml](cis-sysctl-config.yaml) — Talos Declarative Hardening Patch (`19` Checks)
Talos has no `/etc/sysctl.conf`. Its PID 1 daemon (`machined`) applies `machine.sysctls` directly to `/proc/sys/*` immediately without requiring a node reboot. All values **must be quoted strings** (`"0"`, `"1"`).

> **Warning on `rp_filter` (`Talos 5.2.8`):** `CIS_Talos_Linux_Benchmark_v2.0.0.pdf` (p. 56–57) warns to enable `net.ipv4.conf.*.rp_filter: "1"` **only if there are symmetrical routes**; if you use BGP/OSPF or asymmetric CNI overlay routing, remove those two lines or test with `--mode=try` first.

#### Commands to Patch & Re-Verify
```bash
# Point talosctl to your cluster's talosconfig (required so endpoints & mTLS certs are loaded)
export TALOSCONFIG=/path/to/talosconfig

# Optional: inspect your configured nodes and endpoints
talosctl config info

# 1. Recommended: test safely with --mode=try (auto-reverts in 60s if network breaks)
talosctl patch machineconfig --nodes <CP_NODE_IP>,<WORKER_NODE_IP> --patch @cis-sysctl-config.yaml --mode=try

# 2. Apply permanently to all nodes (controlplane + workers)
talosctl patch machineconfig --nodes <CP_NODE_IP>,<WORKER_NODE_IP> --patch @cis-sysctl-config.yaml

# 3. Re-run the Job audit and print all 19 checks across every node
./run-k8s-sysctl-audit.sh
```

---

### 3. [talos-cis-12-controls-audit.sh](talos-cis-12-controls-audit.sh) — Talos API & Kubernetes Controls (`12` Controls)
Audits the remaining `12` recommendations in `CIS_Talos_Linux_Benchmark_v2.0.0.pdf` by querying the Talos API via `talosctl`:

| Control | Level | Assessment | What the Script Checks |
| :--- | :---: | :---: | :--- |
| **`1.1.1`** | 2 | Automated | `talosctl get securitystate` $\rightarrow$ `spec.secureBoot: true` |
| **`1.2.1`** | 1 | Automated | `talosctl get volumestatus STATE` & `EPHEMERAL` $\rightarrow$ `luks2` with `tpm` or `kms` |
| **`1.3`** | 1 | Manual | `talosctl version` server `Tag:` (compares against `EXPECTED_TALOS_VERSION` if set) |
| **`2.1`** | 1 | Automated | `talosctl get timeserver` ($\ge 2$ servers) & `get timestatus` (`synced: true`) |
| **`3.1`** | 1 | Automated | `allowSchedulingOnControlPlanes` is `false`/unset *(controlplane nodes only)* |
| **`3.2`** | 1 | Automated | `talosctl get admissioncontrolconfigs` $\rightarrow$ `PodSecurity` `enforce: restricted` *(controlplane only)* |
| **`4.1`** | 1 | Automated | `talosctl config info` $\rightarrow$ active `Roles: os:...` |
| **`5.3.1.1`** | 2 | Manual | Controlplane Ingress Firewall (`NetworkDefaultActionConfig` `ingress: block` + `NetworkRuleConfig`) |
| **`5.3.2.1`** | 2 | Manual | Worker Ingress Firewall (`NetworkDefaultActionConfig` `ingress: block` + `NetworkRuleConfig`) |
| **`5.4.1`** | 1 | Manual | `talosctl get kubespanidentities` $\rightarrow$ `publicKey` present |
| **`6.1.1`** | 1 | Automated | `KmsgLogConfig` `url:` (`tcp://` or `udp://`) or `talos.logging.kernel=` in `cmdline` |
| **`6.2.1`** | 1 | Automated | `machine.logging.destinations` `endpoint:` (`tcp://` or `udp://`) |

#### Commands to Run
```bash
export TALOSCONFIG=/path/to/talosconfig

# Audit a control plane node and a worker node
./talos-cis-12-controls-audit.sh --nodes <CP_NODE_IP>
./talos-cis-12-controls-audit.sh --nodes <WORKER_NODE_IP>

# Or pass --talosconfig explicitly and customize optional checks (e.g., Level 2 / single-cluster):
EXPECTED_TALOS_VERSION="v1.13.12" \
REQUIRE_SECUREBOOT=1 \
REQUIRE_INGRESS_FIREWALL=1 \
REQUIRE_KUBESPAN=0 \
  ./talos-cis-12-controls-audit.sh --nodes <CP_NODE_IP> --talosconfig /path/to/talosconfig
```

#### Available Environment Toggles
* `EXPECTED_TALOS_VERSION="v1.13.12"` — fail `1.3` if node runs a different version (otherwise `[INFO]`).
* `STRICT_MANUAL=1` — fail `1.3` if `EXPECTED_TALOS_VERSION` is not provided.
* `REQUIRE_SECUREBOOT=0` — treat `1.1.1` (Level 2) as `[INFO]` (e.g., if cloud/hypervisor lacks SecureBoot).
* `REQUIRE_INGRESS_FIREWALL=0` — treat `5.3.1.1` / `5.3.2.1` (Level 2) as `[INFO]`.
* `REQUIRE_KUBESPAN=0` — treat `5.4.1` as `[INFO]` if KubeSpan is not required on your network.
