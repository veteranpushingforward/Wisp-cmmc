# WISP-01: Information Security Program & Governance Policy

| Field | Value |
| --- | --- |
| **Control ID** | `WISP-01` |
| **WISP Section** | Section 1 - Security Program & Governance |
| **NIST SP 800-171 / CMMC** | `3.12.1` / `CA.L2-3.12.1` (Level 2) |
| **Organization** | Veteran Pushing Forward LLC |
| **Owner / Security Coordinator** | David Ingles (Veteran Pushing Forward LLC) |
| **Effective Date** | `2026-12-17` |
| **Review Cadence** | Annual (next scheduled review: `2027-12-17`) or upon material environment/regulatory change |
| **In-Scope Reference Asset** | `AST-LOCAL-HOST` (`dvd-muss-puss`) and all CUI boundaries (`BND-CUI-ENCLAVE`, `BND-CLOUD-COLLAB`) |

## 1. Purpose & Scope

This policy establishes the Written Information Security Program (WISP) governance framework for **Veteran Pushing Forward LLC**. It applies to all organizational systems, enclaves, cloud collaboration workspaces, personnel, and contractors handling Controlled Unclassified Information (CUI), Federal Contract Information (FCI), or supporting Security Protection Assets.

## 2. Designated Information Security Coordinator

**David Ingles** is designated as the Information Security Coordinator for Veteran Pushing Forward LLC with authority and responsibility to:

1. Maintain, publish, and enforce this WISP and associated NIST SP 800-171 / CMMC Level 2 control baselines.
2. Oversee periodic security assessments, read-only technical posture collection, and evidence retention with cryptographic integrity verification (SHA-256).
3. Track and drive remediation of identified control gaps through the Plan of Action & Milestones (POA&M) register.
4. Coordinate incident response, workforce awareness, and third-party safeguard reviews.

## 3. Concrete Operational Requirements

1. **WISP Maintenance & Version Control:** All WISP policies, System Security Plan (SSP) drafts, and supporting procedures must be maintained under version control and linked to controls in `data/wisp_cmmc.db` with SHA-256 checksums.
2. **Annual Safeguard Assessment:** At least once every 12 months, the Security Coordinator must evaluate administrative, technical, and physical safeguards against NIST SP 800-171 Rev. 2 / CMMC Level 2 practices using both automated read-only collectors (`local_posture`, `network_and_services`, `access_and_audit`) and manual policy/attestation reviews.
3. **POA&M Governance:** Any control missing verified evidence or failing assessment criteria must have an active POA&M item with an assigned owner, concrete milestones, risk rating, and target completion date reviewed monthly.
4. **Exception & Change Review:** Material changes to CUI boundaries (`BND-CUI-ENCLAVE`, `BND-CLOUD-COLLAB`), privileged access, or cryptographic controls require Security Coordinator review and updated SSP documentation within 30 days.

## 4. Roles & Approval

- **Policy Owner:** David Ingles, Veteran Pushing Forward LLC
- **Adopted Effective:** `2026-12-17`
