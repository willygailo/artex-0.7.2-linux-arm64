# CIS Linux Host, Container Runtime & Kubernetes Posture (`KB-LNX-001`)

## Summary
Read-only hardening checklist for self-hosted Linux hosts, Docker/Podman containers, reverse proxies, and Kubernetes manifests/clusters.

## When to Consult
- Authorized IaC repos, Dockerfiles, Compose files, systemd units, Kubernetes YAMLs, or Linux host configs are in scope (`iac_k8s_worker`, `cloud_worker`, `remediation_worker`).

## Standards
- CIS Linux & CIS Docker/Kubernetes Benchmarks
- OWASP Docker / Kubernetes Top 10 & `policies/hardening/{linux-host-ssh,reverse-proxy-edge}.yaml`

## Checklist / Signals
- **Linux host & SSH:** `PermitRootLogin no`, `PasswordAuthentication no`, default-deny firewall (`ufw`/`nftables`), automatic security updates, durable rotated audit logs (`auditd`/JSONL `0600`), minimal SUID binaries, hardened `sysctl`.
- **Containers:** Non-root `USER` (e.g., `10001`), `read_only: true` rootfs with bounded `tmpfs`, `init: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, memory caps, hardened `seccomp` + AppArmor/SELinux (flag `privileged: true`, `docker.sock` mounts, `seccomp=unconfined`, `:latest` mutable tags).
- **Network & secrets:** Loopback (`127.0.0.1`) bindings, `internal: true` DB/LLM networks, digest-pinned data-store images, no credentials in process argv or Compose plaintext.
- **Reverse proxy:** TLS 1.2/1.3, HSTS, security headers, external `403` on `/metrics`/debug routes, `flush_interval -1` / `proxy_buffering off` for SSE, login rate limits.
- **Kubernetes:** Least-privilege RBAC (no wildcard `*` or `cluster-admin` bindings), `NetworkPolicy` default-deny, `PodSecurity` restricted profile, encrypted Secrets/KMS, immutable image digests.

## Safe Verification Approach
- Run read-only static checks (`trivy config`, `checkov`, `hadolint`, `conftest`, `yq`) and manual config review with exact `file:line` references.
- Never alter host firewall rules, reload kernels, or touch live cluster workloads during an audit.

## Human Approval Trigger
- Request operator review before applying `systemd`, AppArmor/gVisor, firewall, or Kubernetes RBAC changes on live hosts.

## Remediation & Detection
- Verify backups with ephemeral `--network none` restore tests (`ops.sh verify-backup`), scrape `/metrics` internally with `ARTEX_METRICS_TOKEN`, and alert on auth-failure and guard-block spikes.
