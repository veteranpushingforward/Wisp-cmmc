# MP.L1-3.8.3: Media Sanitization & Disposal Procedure

| Field | Value |
| --- | --- |
| **Control ID** | `MP.L1-3.8.3` |
| **WISP Section** | Section 9.1 - Media Sanitization & Disposal |
| **NIST SP 800-171 / CMMC** | `3.8.3` / `MP.L1-3.8.3` (Level 1) |
| **Organization** | Veteran Pushing Forward LLC |
| **Owner** | David Ingles (Veteran Pushing Forward LLC) |
| **Effective Date** | `2026-12-17` |
| **Review Cadence** | Annual (next review: `2027-12-17`) and prior to hardware decommissioning or media reuse |
| **In-Scope Reference Asset** | `AST-LOCAL-HOST` (`dvd-muss-puss`) and all removable/fixed media in `BND-CUI-ENCLAVE` |

## 1. Purpose & Scope

This procedure ensures **Veteran Pushing Forward LLC** sanitizes or physically destroys system media (digital and non-digital) containing Federal Contract Information (FCI) or Controlled Unclassified Information (CUI) prior to disposal, return for repair/warranty, or release for reuse, in alignment with NIST SP 800-88 Rev. 1.

## 2. Operational Sanitization & Disposal Requirements

1. **Pre-Disposal Classification & Inventory Check:**
   - Before any workstation (`AST-LOCAL-HOST`), SSD/NVMe drive, SD/MMC card, USB drive, or printed CUI document leaves organizational control, the Owner must verify whether FCI/CUI was stored or cached on the media.
2. **Digital Media Sanitization (Reuse or Controlled Release):**
   - **NVMe / SSD / Flash Media:** Execute hardware cryptographic erase (`nvme format -s 2` or ATA Secure Erase) followed by LUKS header destruction (`cryptsetup erase`) where applicable, and verify zeroed blocks.
   - **Encrypted Volumes:** Destroy all LUKS keyslots/headers and overwrite backing partitions before repurposing any volume.
3. **Physical Destruction (End-of-Life or Failed Media):**
   - Media that cannot be verified as sanitized (failed drives, optical media, defective flash storage) must be physically destroyed (shredded, crushed, or incinerated via a vetted disposal provider or witnessed destruction).
   - Printed FCI/CUI paper media must be cross-cut shredded prior to disposal.
4. **Verification & Chain-of-Custody Record:**
   - Record asset/serial identifier, sanitization method (`Clear`, `Purge`, or `Destroy`), date, and performer sign-off by **David Ingles**, retaining certificates of destruction or sanitization logs as compliance evidence.
