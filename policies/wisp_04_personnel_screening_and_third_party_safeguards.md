# WISP-04: Personnel Screening & Third-Party Safeguard Policy

| Field | Value |
| --- | --- |
| **Control ID** | `WISP-04` |
| **WISP Section** | Section 4 - Service Provider & Personnel Safeguards |
| **NIST SP 800-171 / CMMC** | `3.9.1` / `PS.L2-3.9.1` (Level 2) |
| **Organization** | Veteran Pushing Forward LLC |
| **Owner** | David Ingles (Veteran Pushing Forward LLC) |
| **Effective Date** | `2026-12-17` |
| **Review Cadence** | Annual (next scheduled review: `2027-12-17`), prior to granting CUI access, and at vendor onboarding/renewal |
| **In-Scope Reference Asset** | `AST-LOCAL-HOST` (`dvd-muss-puss`) and third-party services (`AST-CLOUD-VAULT-01`) |

## 1. Purpose & Scope

This policy establishes personnel screening requirements prior to authorizing access to systems containing Controlled Unclassified Information (CUI) and mandates security safeguard requirements for third-party service providers supporting **Veteran Pushing Forward LLC**.

## 2. Concrete Operational Requirements

1. **Pre-Access Personnel Screening:** Prior to provisioning accounts or privileged access (`sudo`, `docker`, cloud admin, or `BND-CUI-ENCLAVE` VPN/SSH access), candidates, employees, and contractors must undergo identity verification, employment/reference verification, and role-appropriate background screening approved by the Owner.
2. **Access Termination & Transfer Controls:** Upon personnel separation or role change, all local (`AST-LOCAL-HOST`), firewall (`AST-FW-EDGE-01`), and cloud (`AST-CLOUD-VAULT-01`) credentials, SSH keys, and MFA tokens must be revoked within 24 hours (immediately for involuntary termination).
3. **Third-Party Service Provider Safeguards:** External service providers and cloud vendors storing, processing, or transmitting CUI must:
   - Meet FedRAMP Moderate equivalency (or higher) where applicable (`AST-CLOUD-VAULT-01`).
   - Execute contractual agreements binding them to NIST SP 800-171 / DFARS 252.204-7012 safeguarding, encryption, and 72-hour cyber incident reporting obligations.
   - Be reviewed annually via SOC 2 Type II, FedRAMP authorization packages, or vendor security attestations.
4. **Least-Privilege Contractor Isolation:** Third-party support personnel may only be granted time-bound, auditable, MFA-protected access scoped strictly to required assets.

## 3. Sign-Off Status

- **Policy Owner:** David Ingles, Veteran Pushing Forward LLC
- **Pending Sign-Off Artifact:** Archived pre-access screening attestation log and executed third-party vendor security addendum / FedRAMP verification records.
