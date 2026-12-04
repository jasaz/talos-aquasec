# Talos Linux CIS v2.0.0 Filtering & Custom Checks for Aqua Host Assurance

This repository aligns Aqua Security's **CIS Distribution Independent Linux Benchmark v2.0.0** ([linux-bench-2.0.0.yaml](linux-bench-2.0.0.yaml), used by **Aqua Host Assurance**) with the official **CIS Talos Linux Benchmark v2.0.0** ([CIS_Talos_Linux_Benchmark_v2.0.0.pdf](CIS_Talos_Linux_Benchmark_v2.0.0.pdf)) as the single source of truth.

---

## 1. Why Section Numbers and Counts Differ Between the Two Documents

Both benchmarks are at version `2.0.0`, but they are **two separate CIS standards** with independent numbering:

1. **`linux-bench-2.0.0.yaml` / `linux-bench-2.0.0-talos.yaml`** implements the **CIS Distribution Independent Linux Benchmark v2.0.0** (`352` leaf checks + `1` header stub `1.1.1` = `353` entries), where `1.1.1` is *Disable unused filesystems*, `3.1`/`3.2` are *Network Parameters*, `4.x` is *Logging*, `5.x` is *SSH/PAM/Users*, and `6.x` is *System File Permissions*.
2. **`CIS_Talos_Linux_Benchmark_v2.0.0.pdf`** is the **CIS Talos Linux Benchmark v2.0.0** (`21` total recommendations across `6` sections), where `1.1.1` is *Install Talos with SecureBoot enabled*, `2.1` is *NTP*, `3.x` is *Kubernetes*, `4.1` is *Talos API RBAC*, `5.x` is *Network Configuration*, and `6.x` is *Kernel/Service Remote Logging*.

### Understanding the `19` vs. `21` Control Count
* `linux-bench-2.0.0-talos.yaml` keeps **`19` checks** as `scored: true`.
* Those `19` checks are **NOT** 19 of the 21 PDF recommendations — they are the expanded `all`/`default` and `IPv4`/`IPv6` sub-checks for **`9` of the `21` recommendations** in `CIS_Talos_Linux_Benchmark_v2.0.0.pdf` (`5.1.1` and `5.2.1`–`5.2.8`).
* The remaining **`12` recommendations** (`21 - 9 = 12`) in `CIS_Talos_Linux_Benchmark_v2.0.0.pdf` are Talos API / Kubernetes controls audited via `talosctl`, which `linux-bench` cannot execute inside a node container.

---

## 2. What `linux-bench-2.0.0-talos.yaml` Covers (`19` Scored Checks = `9` PDF Recommendations)

Every `scored: true` check in [linux-bench-2.0.0-talos.yaml](linux-bench-2.0.0-talos.yaml) checks a live runtime kernel parameter via `sysctl` and maps 1-to-1 to **Sections `5.1.1` and `5.2.1`–`5.2.8`** of [CIS_Talos_Linux_Benchmark_v2.0.0.pdf](CIS_Talos_Linux_Benchmark_v2.0.0.pdf):

| `linux-bench` ID | CIS Talos PDF ID | Profile | Kernel Parameter (`sysctl`) | Expected | Notes from PDF |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `3.1.2.a` | `5.1.1` | Level 2 | `net.ipv4.conf.all.send_redirects` | `0` | PDF Sec 5.1 notes K8s nodes typically act as routers |
| `3.1.2.b` | `5.1.1` | Level 2 | `net.ipv4.conf.default.send_redirects` | `0` | Same as above |
| `3.2.1.a` | `5.2.1` | Level 1 | `net.ipv4.conf.all.accept_source_route` | `0` | Reject IPv4 source-routed packets |
| `3.2.1.b` | `5.2.1` | Level 1 | `net.ipv4.conf.default.accept_source_route` | `0` | Reject IPv4 source-routed packets |
| `3.2.1.e` | `5.2.1` | Level 1 | `net.ipv6.conf.all.accept_source_route` | `0` | Reject IPv6 source-routed packets |
| `3.2.1.f` | `5.2.1` | Level 1 | `net.ipv6.conf.default.accept_source_route` | `0` | Reject IPv6 source-routed packets |
| `3.2.2.a` | `5.2.2` | Level 2 | `net.ipv4.conf.all.accept_redirects` | `0` | Reject IPv4 ICMP redirects |
| `3.2.2.b` | `5.2.2` | Level 2 | `net.ipv4.conf.default.accept_redirects` | `0` | Reject IPv4 ICMP redirects |
| `3.2.2.e` | `5.2.2` | Level 2 | `net.ipv6.conf.all.accept_redirects` | `0` | Reject IPv6 ICMP redirects |
| `3.2.2.f` | `5.2.2` | Level 2 | `net.ipv6.conf.default.accept_redirects` | `0` | Reject IPv6 ICMP redirects |
| `3.2.3.a` | `5.2.3` | Level 2 | `net.ipv4.conf.all.secure_redirects` | `0` | Reject secure ICMP redirects |
| `3.2.3.b` | `5.2.3` | Level 2 | `net.ipv4.conf.default.secure_redirects` | `0` | Reject secure ICMP redirects |
| `3.2.4.a` | `5.2.4` | Level 2 | `net.ipv4.conf.all.log_martians` | `1` | Log suspicious (martian) packets |
| `3.2.4.b` | `5.2.4` | Level 2 | `net.ipv4.conf.default.log_martians` | `1` | Log suspicious (martian) packets |
| `3.2.5.a` | `5.2.5` | Level 1 | `net.ipv4.icmp_echo_ignore_broadcasts` | `1` | Ignore broadcast ICMP requests |
| `3.2.6.a` | `5.2.6` | Level 1 | `net.ipv4.icmp_ignore_bogus_error_responses` | `1` | Ignore bogus ICMP error responses |
| `3.2.8.a` | `5.2.7` | Level 1 | `net.ipv4.tcp_syncookies` | `1` | Enable TCP SYN cookies |
| `3.2.7.a` | `5.2.8` | Level 2 | `net.ipv4.conf.all.rp_filter` | `1` | **Symmetrical routes only** (off by default; breaks BGP/OSPF/asymmetric CNI) |
| `3.2.7.b` | `5.2.8` | Level 2 | `net.ipv4.conf.default.rp_filter` | `1` | **Symmetrical routes only** |

---

## 3. What `linux-bench-2.0.0-talos.yaml` Does NOT Cover

### A. Controls Marked `scored: false` (`301` Flipped / `333` Total Unscored Leaf Checks)

Of the `320` originally `scored: true` checks in `linux-bench-2.0.0.yaml`, **`301` were changed to `scored: false`** (joining `33` already unscored entries):

| Generic `linux-bench` Section | Flipped Count | Why Set to `scored: false` |
| :--- | :---: | :--- |
| **`1.1.1.6.a/b`** (`squashfs`) & **`3.1.1.a/c`** (`ip_forward`) | `4` | **Actively break Talos / Kubernetes:** Talos rootfs *is* SquashFS (`rootfs.sqsh`), and K8s CNI pod routing requires `net.ipv4.ip_forward = 1` (PDF Sec 5.1). |
| **`1.1`** (Filesystems, `/etc/fstab`, `/etc/modprobe.d`) | `33` | Omitted in CIS Talos v2.0.0. Talos has no `/etc/fstab`, `/home`, or `/etc/modprobe.d`; partitions (`EFI`, `META`, `STATE`, `EPHEMERAL`) are managed by `machined`. |
| **`1.3`, `1.4`, `1.6`, `1.7`** (AIDE, GRUB, SELinux/AppArmor userland, banners) | `24` | Omitted in CIS Talos v2.0.0. Talos uses signed UKIs (`systemd-boot`) and has no `aide`, GRUB passwords, `/etc/selinux/config`, `/etc/motd`, `/etc/issue`, or GDM. |
| **`1.5`** (`1.5.1.a/b/c/d`, `1.5.2`, `1.5.3.a/b`, `1.5.4`) | `8` | Omitted in CIS Talos v2.0.0 (no `limits.conf`, `systemd-coredump`, `journalctl`, `/etc/sysctl.conf`, or `prelink`; ASLR & `suid_dumpable` are omitted from the Talos PDF). |
| **`2.1`, `2.2`, `2.3`** (`inetd`, legacy daemons, `ntpd`/`chrony`, clients) | `50` | Omitted / false positives on Talos. Talos uses `machined` (not `systemd`) and built-in SNTP (`talosctl get timestatus`), with no package manager (`rpm`/`dpkg`). |
| **`3.1.2.c/d`, `3.2.*.c/d/g/h`** (`/etc/sysctl.conf` greps) & **`3.2.9.a/b`** (`accept_ra`) | `25` | Talos persists sysctls declaratively via `machine.sysctls`, not `/etc/sysctl.conf`. `3.2.9` (`accept_ra`) is omitted in CIS Talos v2.0.0 (Sec 5.2 stops at `5.2.8`). |
| **`3.3`, `3.4`, `3.5`** (TCP Wrappers, `modprobe.d` protocols, static `iptables`) | `21` | Omitted / false positives on Talos. Talos has no `/etc/hosts.allow` or `modprobe.d`, and manages host firewalling via `NetworkDefaultActionConfig` (`nftables`). |
| **`4.1`, `4.2`** (`auditd`, `rsyslog`, `systemd-journald`, `/var/log`) | `44` | Talos uses an in-memory ring buffer and ships logs remotely (`KmsgLogConfig` / `machine.logging`). |
| **`5.1`–`5.6`** (`cron`, `sshd`, PAM, `/etc/shadow`, `bashrc`, `su`) | `57` | Talos has **no SSH, no PAM, no `cron`, no `sudo`, and no shell/login accounts** (PDF p. 7). Replaced by Talos API mTLS RBAC (`4.1`). |
| **`6.1`, `6.2`** (`/etc/passwd`, `/etc/shadow`, world-writable files, user dotfiles) | `35` | Rootfs is an immutable read-only SquashFS image with no interactive local user accounts or home directories. |

*(Note: For the complete line-by-line rationale of all `352` leaf checks, see [docs/cis-linux-2.0.0-to-talos-2.0.0-mapping.md](docs/cis-linux-2.0.0-to-talos-2.0.0-mapping.md).)*

### B. Remaining `12` CIS Talos v2.0.0 Controls Outside `linux-bench` Scope (`talosctl` Required)

These **`12` recommendations** from `CIS_Talos_Linux_Benchmark_v2.0.0.pdf` **cannot** be added cleanly to `linux-bench-2.0.0-talos.yaml` because:
1. `linux-bench` executes local host shell commands inside the Aqua Enforcer container, whereas these controls require **`talosctl`** and **mTLS client certificates (`talosconfig`)** to query the Talos API (`apid`).
2. Aqua Host Assurance's built-in **Linux CIS** scanner maps results to Aqua's fixed CIS Distribution Independent Linux v2.0.0 control catalog (`1.1.1`–`6.2.20.b`), so arbitrary new IDs will not map in the Aqua Linux CIS UI.

Audit these `12` controls separately using `talosctl` (and `kube-bench` / admission policies for Kubernetes controls `3.1` and `3.2`):

| CIS Talos PDF ID | Title | Profile | Official Audit Command (`CIS_Talos_Linux_Benchmark_v2.0.0.pdf`) |
| :--- | :--- | :--- | :--- |
| **`1.1.1`** | Install Talos with SecureBoot enabled | Level 2 (Auto) | `talosctl --nodes <IP> get securitystate` (`SECUREBOOT: true`) |
| **`1.2.1`** | Encrypt System Disks (`STATE` & `EPHEMERAL`) with KMS or TPM | Level 1 (Auto) | `talosctl --nodes <IP> get volumestatus STATE -o yaml` & `EPHEMERAL` (`encryptionProvider: luks2`, `kms` or `tpm`) |
| **`1.3`** | Ensure updated software is installed | Level 1 (Manual) | `talosctl version` compared against latest stable Talos release |
| **`2.1`** | Ensure NTP is configured (`>= 2` servers) | Level 1 (Auto) | `talosctl get timeserver --nodes <IP> -o yaml` & `talosctl get timestatus --nodes <IP> -o yaml` |
| **`3.1`** | Ensure control plane scheduling is disabled | Level 1 (Auto) | `talosctl --nodes <IP> get machineconfig v1alpha1 -o yaml \| yq -r '.spec' \| yq 'select(document_index == 0) \| .cluster.allowSchedulingOnControlPlanes'` (`false` or empty) |
| **`3.2`** | Ensure Pod Security Standards policy is `restricted` | Level 1 (Auto) | `talosctl --nodes <IP> get admissioncontrolconfigs -o yaml \| yq '.spec.config[0].configuration.defaults.enforce'` (`restricted`) |
| **`4.1`** | Ensure RBAC is enabled | Level 1 (Auto) | `talosctl config info` (`Roles:` scoped e.g. `os:admin`, `os:reader`) |
| **`5.3.1.1`** | Apply an appropriate control plane firewall policy | Level 2 (Manual) | `talosctl --nodes <IP> get machineconfig v1alpha1 -o yaml \| yq .spec \| yq 'select(.kind == "NetworkDefaultActionConfig"),select(.kind == "NetworkRuleConfig")'` |
| **`5.3.2.1`** | Apply an appropriate worker node firewall policy | Level 2 (Manual) | Same `talosctl` command on worker nodes |
| **`5.4.1`** | Enable KubeSpan where network level encryption is required | Level 1 (Manual) | `talosctl get kubespanidentities --nodes <IP>` & `talosctl get kubespanpeerstatuses --nodes <IP>` |
| **`6.1.1`** | Ensure kernel logging is configured to send logs to a remote service | Level 1 (Auto) | `talosctl --nodes <IP> get machineconfig v1alpha1 -o yaml \| yq .spec \| yq 'select(.kind == "KmsgLogConfig")'` or `talosctl --nodes <IP> get cmdline \| grep 'talos.logging.kernel'` |
| **`6.2.1`** | Ensure service logging is configured | Level 1 (Auto) | `talosctl --nodes <IP> get machineconfig v1alpha1 -o yaml \| yq '.spec.machine.logging.destinations'` |

---

## 4. Repository Layout

- [linux-bench-2.0.0-talos.yaml](linux-bench-2.0.0-talos.yaml) — Line-preserving copy of `linux-bench-2.0.0.yaml` with `301` non-applicable / non-PDF controls flipped to `scored: false` and the `19` PDF-matched controls kept `scored: true` (uploadable directly into Aqua Custom Compliance).
- [linux-bench-2.0.0.yaml](linux-bench-2.0.0.yaml) — Original Aqua Linux CIS v2.0.0 benchmark file.
- [CIS_Talos_Linux_Benchmark_v2.0.0.pdf](CIS_Talos_Linux_Benchmark_v2.0.0.pdf) — Official CIS Talos Linux Benchmark v2.0.0 specification (gitignored locally; not pushed to GitHub).
- [talos-scripts/README.md](talos-scripts/README.md) — Detailed walkthrough & command reference for the Talos operational scripts below.
- [talos-scripts/cis-sysctl-config.yaml](talos-scripts/cis-sysctl-config.yaml) — Declarative `machine.sysctls` patch for Talos Linux nodes matching `CIS_Talos_Linux_Benchmark_v2.0.0.pdf` Sections `5.1.1` & `5.2.1`–`5.2.8`.
- [talos-scripts/run-k8s-sysctl-audit.sh](talos-scripts/run-k8s-sysctl-audit.sh) & [talos-scripts/k8s-cis-sysctl-audit-job.yaml](talos-scripts/k8s-cis-sysctl-audit-job.yaml) — Kubernetes `Job` + runner script (`busybox:1.36`, `hostNetwork: true`) that audits the `19` kernel `sysctl` controls across all Talos nodes, prints results straight to stdout, and auto-cleans up.
- [talos-scripts/talos-cis-12-controls-audit.sh](talos-scripts/talos-cis-12-controls-audit.sh) — Audit script covering the remaining `12` Talos-API / Kubernetes controls (`1.1.1`, `1.2.1`, `1.3`, `2.1`, `3.1`, `3.2`, `4.1`, `5.3.1.1`, `5.3.2.1`, `5.4.1`, `6.1.1`, `6.2.1`).
- [docs/cis-linux-2.0.0-to-talos-2.0.0-mapping.md](docs/cis-linux-2.0.0-to-talos-2.0.0-mapping.md) — **Audit & compliance reference documentation** (not executed by Aqua or scripts): provides the full check-by-check mapping and technical justification for all `352` `linux-bench` leaf checks (`19` kept `scored: true`, `333` marked `scored: false` on Talos) and all `21` CIS Talos v2.0.0 PDF controls (`9` sysctl + `12` `talosctl` API controls), for security reviews and auditors.

---

## 5. Usage

### 1. Custom Compliance in Aqua Host Assurance (`19` Kernel Checks)
Upload [linux-bench-2.0.0-talos.yaml](linux-bench-2.0.0-talos.yaml) as a Custom Compliance / Linux CIS benchmark in Aqua and attach it to your Talos Host Assurance Policy so only the `19` PDF-aligned runtime `sysctl` checks (`5.1.1` & `5.2.1`–`5.2.8`) remain `scored: true`.

### 2. Harden Talos Nodes for the `19` Kernel Checks
Review `net.ipv4.conf.*.rp_filter` first if your cluster uses asymmetrical routing / BGP / OSPF, then apply [talos-scripts/cis-sysctl-config.yaml](talos-scripts/cis-sysctl-config.yaml):

```bash
talosctl patch machineconfig --nodes <IP> --patch @talos-scripts/cis-sysctl-config.yaml
```

### 3. Verify the `19` Kernel Checks Directly via Kubernetes `Job`
Run [talos-scripts/run-k8s-sysctl-audit.sh](talos-scripts/run-k8s-sysctl-audit.sh) (which launches [talos-scripts/k8s-cis-sysctl-audit-job.yaml](talos-scripts/k8s-cis-sysctl-audit-job.yaml) across every node, prints all `19` checks directly to your terminal, and cleans up):

```bash
./talos-scripts/run-k8s-sysctl-audit.sh
```

### 4. Audit the Remaining `12` Talos-API Controls
Run [talos-scripts/talos-cis-12-controls-audit.sh](talos-scripts/talos-cis-12-controls-audit.sh) from your management host or CI pipeline where `talosconfig` lives:

```bash
./talos-scripts/talos-cis-12-controls-audit.sh --nodes <NODE_IP>
```

*(Note: Controls `3.1` and `3.2` are also evaluated natively at the Kubernetes layer by KubeEnforcer / `kube-bench`.)*
