# IR.L2-3.6.1: Incident Handling Plan

| Field | Value |
| --- | --- |
| **Control ID** | `IR.L2-3.6.1` |
| **WISP Section** | Section 8.1 - Incident Response Capability |
| **NIST SP 800-171 / CMMC** | `3.6.1` / `IR.L2-3.6.1` (Level 2) |
| **Organization** | Veteran Pushing Forward LLC |
| **Owner** | David Ingles (Veteran Pushing Forward LLC) |
| **Effective Date** | `2026-12-17` |
| **Review Cadence** | Annual (next review: `2027-12-17`) and after any reportable security incident |
| **In-Scope Reference Asset** | `AST-LOCAL-HOST` (`dvd-muss-puss`) and CUI boundaries (`BND-CUI-ENCLAVE`, `BND-CLOUD-COLLAB`) |

## 1. Purpose & Scope

This plan establishes an operational incident-handling capability for **Veteran Pushing Forward LLC** covering preparation, detection, analysis, containment, recovery, and user response activities across all organizational systems handling CUI or FCI.

## 2. Operational Incident-Handling Lifecycle

1. **Preparation:**
   - Maintain current asset inventories (`AST-LOCAL-HOST`, `AST-FW-EDGE-01`, `AST-CLOUD-VAULT-01`), system backups, and verified read-only collector baselines (`local_posture`, `network_and_services`, `access_and_audit`).
   - Designate **David Ingles** as Incident Response Lead and primary DFARS 252.204-7012 / CUI reporting point of contact.
2. **Detection & User Response:**
   - Workforce members must immediately report suspected phishing, lost devices, anomalous logins, or unauthorized CUI exposure to the Owner via designated secure channels.
   - Monitor `systemd-journald`, `/var/log/auth.log`, `/var/log/syslog`, firewall logs (`ufw`), and cloud workspace audit logs.
3. **Analysis & Triage:**
   - Preserve volatile/log evidence (collect read-only posture snapshots and log digests with SHA-256 checksums before modifying system state).
   - Classify severity (`Low`, `Medium`, `High`, `Critical`) and determine whether CUI or FCI was potentially compromised.
4. **Containment:**
   - Isolate affected hosts from `BND-CUI-ENCLAVE` or external networks (`tailscaled` / `ufw`), revoke compromised SSH/MFA/cloud credentials, and lock affected user accounts.
   - For suspected cyber incidents involving CUI, initiate DFARS 72-hour DIBNet reporting assessment and preserve forensic images/logs for at least 90 days.
5. **Eradication & Recovery:**
   - Remove malicious artifacts, patch exploited flaws, rotate all affected secrets/keys, validate host integrity against clean baselines, and restore from verified encrypted backups.
6. **Post-Incident Lessons Learned:**
   - Document root cause, timeline, corrective actions, and any new POA&M items within 15 business days of incident closure.
