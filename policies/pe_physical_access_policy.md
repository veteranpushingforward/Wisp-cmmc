# PE.L1-3.10.1: Physical Access Control Policy

| Field | Value |
| --- | --- |
| **Control ID** | `PE.L1-3.10.1` |
| **WISP Section** | Section 10.1 - Physical Access Controls |
| **NIST SP 800-171 / CMMC** | `3.10.1` / `PE.L1-3.10.1` (Level 1) |
| **Organization** | Veteran Pushing Forward LLC |
| **Owner** | David Ingles (Veteran Pushing Forward LLC) |
| **Effective Date** | `2026-12-17` |
| **Review Cadence** | Annual (next review: `2027-12-17`) and upon office/workspace relocation or personnel change |
| **In-Scope Reference Asset** | `AST-LOCAL-HOST` (`dvd-muss-puss`) and `AST-FW-EDGE-01` within `BND-CUI-ENCLAVE` |

## 1. Purpose & Scope

This policy establishes physical access safeguards for **Veteran Pushing Forward LLC** to limit physical access to organizational systems, equipment, and respective operating environments (`BND-CUI-ENCLAVE`) strictly to authorized individuals.

## 2. Operational Physical Safeguard Requirements

1. **Authorized Facility & Workspace Access:**
   - Systems handling FCI or CUI (`AST-LOCAL-HOST`, `AST-FW-EDGE-01`) must operate within locked, access-controlled premises where physical entry is restricted to authorized personnel (**David Ingles** and explicitly authorized representatives).
   - Physical keys, access badges, or smart locks must be inventoried, never shared, and immediately revoked/rekeyed if lost or upon personnel separation.
2. **Workstation & Equipment Protection:**
   - Endpoints must enforce automatic screen locking after inactivity (<= 15 minutes) and require local authentication to unlock.
   - When unattended in shared or semi-public areas, portable devices containing CUI/FCI must be locked in secure storage or kept under continuous physical control.
3. **Visitor Escort & Auditability:**
   - Any maintenance technician, contractor, or visitor entering areas housing `BND-CUI-ENCLAVE` equipment must be authorized in advance, logged with date/time/purpose, and continuously escorted while CUI systems or displays are accessible.
   - Sensitive printed materials and screens displaying CUI must be positioned or shielded against unauthorized viewing ("clean desk" practice).
4. **Device & Hardware Security:**
   - Physical ports/interfaces not required for operations must remain unused/controlled, and full-disk encryption (LUKS) is required on portable or removable CUI storage to mitigate physical theft risk.
