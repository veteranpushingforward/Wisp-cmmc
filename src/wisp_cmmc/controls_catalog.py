"""Core WISP and NIST SP 800-171 / CMMC practice definitions for seeding."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ControlDefinition:
    """Normalized compliance control mapping WISP sections to NIST 800-171 / CMMC."""

    control_id: str
    framework: str
    domain: str
    nist_800_171_ref: str | None
    cmmc_practice_id: str | None
    wisp_section: str | None
    title: str
    description: str
    cmmc_level: int | None
    owner: str = "Security Officer"


CORE_CONTROLS: tuple[ControlDefinition, ...] = (
    # WISP Governance & Programmatic Controls
    ControlDefinition(
        control_id="WISP-01",
        framework="WISP",
        domain="Governance & Program Management",
        nist_800_171_ref="3.12.1",
        cmmc_practice_id="CA.L2-3.12.1",
        wisp_section="Section 1 - Security Program & Governance",
        title="Designated Information Security Coordinator and WISP Maintenance",
        description=(
            "Designate a qualified security coordinator, maintain the Written Information "
            "Security Program (WISP), and review administrative, technical, and physical "
            "safeguards at least annually."
        ),
        cmmc_level=2,
        owner="CISO / Security Coordinator",
    ),
    ControlDefinition(
        control_id="WISP-02",
        framework="WISP",
        domain="Risk Assessment",
        nist_800_171_ref="3.11.1",
        cmmc_practice_id="RA.L2-3.11.1",
        wisp_section="Section 2 - Risk Assessment & Asset Inventory",
        title="Periodic Risk Assessment and CUI Boundary Scoping",
        description=(
            "Identify reasonably foreseeable internal and external threats to CUI and "
            "sensitive data, evaluate safeguard effectiveness, and document system boundaries."
        ),
        cmmc_level=2,
        owner="CISO / Security Coordinator",
    ),
    ControlDefinition(
        control_id="WISP-03",
        framework="WISP",
        domain="Awareness and Training",
        nist_800_171_ref="3.2.1",
        cmmc_practice_id="AT.L2-3.2.1",
        wisp_section="Section 3 - Workforce Training & Acceptable Use",
        title="Security Awareness Training and Policy Acknowledgment",
        description=(
            "Ensure managers, system users, and contractors receive security awareness "
            "training upon onboarding and annually thereafter, acknowledging WISP policies."
        ),
        cmmc_level=2,
        owner="HR / Security Coordinator",
    ),
    ControlDefinition(
        control_id="WISP-04",
        framework="WISP",
        domain="Personnel & Third-Party Oversight",
        nist_800_171_ref="3.9.1",
        cmmc_practice_id="PS.L2-3.9.1",
        wisp_section="Section 4 - Service Provider & Personnel Safeguards",
        title="Personnel Screening and Third-Party Safeguard Requirements",
        description=(
            "Screen individuals prior to authorizing access to systems containing CUI and "
            "require third-party service providers to maintain appropriate security safeguards."
        ),
        cmmc_level=2,
        owner="HR / Procurement",
    ),
    # NIST SP 800-171 / CMMC Core Practices mapped with WISP sections
    ControlDefinition(
        control_id="AC.L1-3.1.1",
        framework="CMMC / NIST SP 800-171",
        domain="Access Control",
        nist_800_171_ref="3.1.1",
        cmmc_practice_id="AC.L1-3.1.1",
        wisp_section="Section 5.1 - Authorized Access Control",
        title="Authorized Access Control",
        description=(
            "Limit system access to authorized users, processes acting on behalf of "
            "authorized users, and devices (including other systems)."
        ),
        cmmc_level=1,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="AC.L1-3.1.2",
        framework="CMMC / NIST SP 800-171",
        domain="Access Control",
        nist_800_171_ref="3.1.2",
        cmmc_practice_id="AC.L1-3.1.2",
        wisp_section="Section 5.2 - Transaction & Function Control",
        title="Transaction and Function Control",
        description=(
            "Limit system access to the types of transactions and functions that "
            "authorized users are permitted to execute."
        ),
        cmmc_level=1,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="AC.L2-3.1.5",
        framework="CMMC / NIST SP 800-171",
        domain="Access Control",
        nist_800_171_ref="3.1.5",
        cmmc_practice_id="AC.L2-3.1.5",
        wisp_section="Section 5.3 - Least Privilege",
        title="Least Privilege",
        description=(
            "Employ the principle of least privilege, including for specific security "
            "functions and privileged accounts."
        ),
        cmmc_level=2,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="AC.L2-3.1.12",
        framework="CMMC / NIST SP 800-171",
        domain="Access Control",
        nist_800_171_ref="3.1.12",
        cmmc_practice_id="AC.L2-3.1.12",
        wisp_section="Section 5.4 - Remote Access Control",
        title="Control Remote Access",
        description=(
            "Monitor and control remote access sessions, enforcing encrypted channels "
            "and centralized access mediation."
        ),
        cmmc_level=2,
        owner="Network Engineering",
    ),
    ControlDefinition(
        control_id="AU.L2-3.3.1",
        framework="CMMC / NIST SP 800-171",
        domain="Audit and Accountability",
        nist_800_171_ref="3.3.1",
        cmmc_practice_id="AU.L2-3.3.1",
        wisp_section="Section 6.1 - System Auditing & Logging",
        title="System Auditing",
        description=(
            "Create and retain system audit logs and records to the extent needed to "
            "enable monitoring, analysis, investigation, and reporting of unlawful or "
            "unauthorized system activity."
        ),
        cmmc_level=2,
        owner="Security Operations",
    ),
    ControlDefinition(
        control_id="CM.L2-3.4.1",
        framework="CMMC / NIST SP 800-171",
        domain="Configuration Management",
        nist_800_171_ref="3.4.1",
        cmmc_practice_id="CM.L2-3.4.1",
        wisp_section="Section 7.1 - Baseline Configurations & Inventory",
        title="System Baseline Configuration",
        description=(
            "Establish and maintain baseline configurations and inventories of "
            "organizational systems (including hardware, software, firmware, and documentation)."
        ),
        cmmc_level=2,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="CM.L2-3.4.6",
        framework="CMMC / NIST SP 800-171",
        domain="Configuration Management",
        nist_800_171_ref="3.4.6",
        cmmc_practice_id="CM.L2-3.4.6",
        wisp_section="Section 7.2 - Least Functionality",
        title="Least Functionality",
        description=(
            "Employ the principle of least functionality by configuring organizational "
            "systems to provide only essential capabilities."
        ),
        cmmc_level=2,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="IA.L1-3.5.1",
        framework="CMMC / NIST SP 800-171",
        domain="Identification and Authentication",
        nist_800_171_ref="3.5.1",
        cmmc_practice_id="IA.L1-3.5.1",
        wisp_section="Section 5.5 - Identification and Authentication",
        title="Identification",
        description=(
            "Identify system users, processes acting on behalf of users, and devices."
        ),
        cmmc_level=1,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="IA.L2-3.5.3",
        framework="CMMC / NIST SP 800-171",
        domain="Identification and Authentication",
        nist_800_171_ref="3.5.3",
        cmmc_practice_id="IA.L2-3.5.3",
        wisp_section="Section 5.6 - Multifactor Authentication",
        title="Multifactor Authentication",
        description=(
            "Use multifactor authentication for local and network access to privileged "
            "accounts and for network access to non-privileged accounts."
        ),
        cmmc_level=2,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="IR.L2-3.6.1",
        framework="CMMC / NIST SP 800-171",
        domain="Incident Response",
        nist_800_171_ref="3.6.1",
        cmmc_practice_id="IR.L2-3.6.1",
        wisp_section="Section 8.1 - Incident Response Capability",
        title="Incident Handling",
        description=(
            "Establish an operational incident-handling capability for organizational "
            "systems that includes preparation, detection, analysis, containment, "
            "recovery, and user response activities."
        ),
        cmmc_level=2,
        owner="Security Operations",
    ),
    ControlDefinition(
        control_id="MP.L1-3.8.3",
        framework="CMMC / NIST SP 800-171",
        domain="Media Protection",
        nist_800_171_ref="3.8.3",
        cmmc_practice_id="MP.L1-3.8.3",
        wisp_section="Section 9.1 - Media Sanitization & Disposal",
        title="Media Disposal",
        description=(
            "Sanitize or destroy system media containing Federal Contract Information "
            "or CUI before disposal or release for reuse."
        ),
        cmmc_level=1,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="PE.L1-3.10.1",
        framework="CMMC / NIST SP 800-171",
        domain="Physical Protection",
        nist_800_171_ref="3.10.1",
        cmmc_practice_id="PE.L1-3.10.1",
        wisp_section="Section 10.1 - Physical Access Controls",
        title="Limit Physical Access",
        description=(
            "Limit physical access to organizational systems, equipment, and the "
            "respective operating environments to authorized individuals."
        ),
        cmmc_level=1,
        owner="Facilities / Security",
    ),
    ControlDefinition(
        control_id="SC.L1-3.13.1",
        framework="CMMC / NIST SP 800-171",
        domain="System and Communications Protection",
        nist_800_171_ref="3.13.1",
        cmmc_practice_id="SC.L1-3.13.1",
        wisp_section="Section 11.1 - Boundary Protection",
        title="Boundary Protection",
        description=(
            "Monitor, control, and protect communications at the external boundaries "
            "and key internal boundaries of organizational systems."
        ),
        cmmc_level=1,
        owner="Network Engineering",
    ),
    ControlDefinition(
        control_id="SC.L2-3.13.8",
        framework="CMMC / NIST SP 800-171",
        domain="System and Communications Protection",
        nist_800_171_ref="3.13.8",
        cmmc_practice_id="SC.L2-3.13.8",
        wisp_section="Section 11.2 - Encryption in Transit",
        title="Data in Transit Confidentiality",
        description=(
            "Implement cryptographic mechanisms to prevent unauthorized disclosure of "
            "CUI during transmission unless otherwise protected by alternative physical safeguards."
        ),
        cmmc_level=2,
        owner="Network Engineering",
    ),
    ControlDefinition(
        control_id="SC.L2-3.13.11",
        framework="CMMC / NIST SP 800-171",
        domain="System and Communications Protection",
        nist_800_171_ref="3.13.11",
        cmmc_practice_id="SC.L2-3.13.11",
        wisp_section="Section 11.3 - FIPS-Validated Cryptography",
        title="CUI Encryption",
        description=(
            "Employ FIPS-validated cryptography when used to protect the confidentiality "
            "of CUI."
        ),
        cmmc_level=2,
        owner="Security Engineering",
    ),
    ControlDefinition(
        control_id="SI.L1-3.14.1",
        framework="CMMC / NIST SP 800-171",
        domain="System and Information Integrity",
        nist_800_171_ref="3.14.1",
        cmmc_practice_id="SI.L1-3.14.1",
        wisp_section="Section 12.1 - Flaw & Patch Management",
        title="Flaw Remediation",
        description=(
            "Identify, report, and correct system flaws in a timely manner."
        ),
        cmmc_level=1,
        owner="IT Administration",
    ),
    ControlDefinition(
        control_id="SI.L1-3.14.2",
        framework="CMMC / NIST SP 800-171",
        domain="System and Information Integrity",
        nist_800_171_ref="3.14.2",
        cmmc_practice_id="SI.L1-3.14.2",
        wisp_section="Section 12.2 - Malicious Code Protection",
        title="Malicious Code Protection",
        description=(
            "Provide protection from malicious code at designated locations within "
            "organizational systems."
        ),
        cmmc_level=1,
        owner="Security Operations",
    ),
)
