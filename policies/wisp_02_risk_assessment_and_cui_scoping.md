# WISP-02: Periodic Risk Assessment & CUI Boundary Scoping Policy

| Field | Value |
| --- | --- |
| **Control ID** | `WISP-02` |
| **WISP Section** | Section 2 - Risk Assessment & Asset Inventory |
| **NIST SP 800-171 / CMMC** | `3.11.1` / `RA.L2-3.11.1` (Level 2) |
| **Organization** | Veteran Pushing Forward LLC |
| **Owner** | David Ingles (Veteran Pushing Forward LLC) |
| **Effective Date** | `2026-12-17` |
| **Review Cadence** | Annual (next scheduled review: `2027-12-17`) and prior to major architectural or boundary changes |
| **In-Scope Reference Asset** | `AST-LOCAL-HOST` (`dvd-muss-puss`) |

## 1. Purpose & Scope

This policy defines how **Veteran Pushing Forward LLC** identifies reasonably foreseeable internal and external threats to Controlled Unclassified Information (CUI) and sensitive business data, evaluates safeguard effectiveness, and maintains accurate CUI system boundary and asset inventories.

## 2. Documented CUI Boundaries & Assets

Risk assessments must explicitly cover all in-scope CUI boundaries and assets tracked in `data/wisp_cmmc.db`:

- **`BND-CUI-ENCLAVE` (Local CUI Engineering Enclave, `10.20.0.0/24`):** Engineering workstation `AST-LOCAL-HOST` (`dvd-muss-puss`, CUI Asset) and edge firewall `AST-FW-EDGE-01` (`fw-edge-01.internal`, Security Protection Asset).
- **`BND-CLOUD-COLLAB` (Cloud CUI Collaboration Boundary, SaaS / TLS 1.3):** FedRAMP-authorized cloud storage `AST-CLOUD-VAULT-01` (`cui-vault.cloud.internal`, CUI Asset).

## 3. Concrete Operational Requirements

1. **Asset & Boundary Inventory Maintenance:** Every device, network appliance, and cloud service storing, processing, or transmitting CUI—or providing security protection for CUI—must be categorized per the CMMC Assessment Scope (`CUI`, `Security Protection`, `Contractor Risk Managed`, `Specialized`, or `Out of Scope`) and mapped to a `cui_boundaries` entry.
2. **Threat & Vulnerability Identification:** The Owner must evaluate threats across unauthorized access, credential compromise, unencrypted storage/transit, misconfigured services, missing audit logs, and unpatched software using read-only technical collector output (`local_posture`, `network_and_services`, `access_and_audit`) and vulnerability advisories.
3. **Safeguard Effectiveness Review:** Each identified risk must be scored (`low`, `medium`, `high`, `critical`) against existing technical and administrative safeguards. Residual gaps must be recorded as `poam_items` with target dates and remediation milestones.
4. **Boundary Change Triggers:** Adding new endpoints, VPN/overlay interfaces, or cloud repositories that touch CUI requires a documented boundary scoping update and risk review before CUI is introduced.

## 4. Sign-Off Status

- **Policy Owner:** David Ingles, Veteran Pushing Forward LLC
- **Pending Sign-Off Artifact:** Completed annual risk assessment register sign-off sheet for the `2026–2027` cycle.
