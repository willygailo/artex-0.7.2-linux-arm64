---
name: ssh-ftp-smb-posture
description: "Authorized, non-destructive exposure and configuration posture audit for SSH, FTP/FTPS, and SMB services (banners, supported ciphers/algorithms, TLS/signing posture, SMBv1 check) with zero brute-force, login attempts, or file exfiltration."
---

# ssh-ftp-smb-posture: SSH, FTP & SMB Exposure Review

Perform safe, read-only posture checks on exposed SSH (`22`), FTP (`21`), and SMB (`445`) services strictly inside approved `ScopeGuard` / `task_roe` scope.

## Hard Gates
- **No brute-force, credential spraying, password guessing, or login attempts.**
- **No file reads, share exfiltration, or destructive commands.**
- Keep scans unprivileged (`nmap -sT -sV -Pn`, safe discovery NSE scripts only) and rate-limited.
- Redact any usernames, host comments, or sensitive metadata before recording facts/findings.

## Checklist
1. **SSH (`22`):** Capture banner/version (`nmap -sT -sV -Pn -p 22 --script ssh2-enum-algos <host>`). Flag legacy protocol/weak ciphers (CBC, RC4, SHA-1 KEX, `ssh-dss`), outdated OpenSSH versions (correlate via `cve_intel_worker`), and recommend `PermitRootLogin no` + `PasswordAuthentication no` + key-only auth.
2. **FTP (`21`):** Check cleartext banner and whether explicit TLS (`FTPS`) is supported (`nmap -sT -sV -Pn -p 21 --script ssl-enum-ciphers <host>`). Recommend migrating to SFTP/FTPS, disabling anonymous access, and firewalling port `21`.
3. **SMB (`445`):** Check protocol negotiation and signing posture (`nmap -sT -sV -Pn -p 445 --script smb2-security-mode,smb-protocols <host>`). Flag SMBv1 enabled, missing mandatory message signing, or internet-exposed `445`. Never list/dump private file shares.

## Reporting
- Record exact command, timestamp, target IP/port, and redacted verbatim output as a `tool_output` fact; promote to `report_finding` only when confirmed with concrete remediation (`policies/hardening/linux-host-ssh.yaml`).
