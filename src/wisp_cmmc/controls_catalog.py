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


FRAMEWORK_WISP = "WISP"
FRAMEWORK_CMMC_L1 = "CMMC Level 1"
FRAMEWORK_CMMC_L2 = "CMMC Level 2"

# The 17 NIST SP 800-171 Rev 2 requirements that make up the 15 FAR 52.204-21
# basic safeguarding requirements assessed under CMMC Level 1.
CMMC_L1_NIST_REFS: tuple[str, ...] = (
    "3.1.1",
    "3.1.2",
    "3.1.20",
    "3.1.22",
    "3.5.1",
    "3.5.2",
    "3.8.3",
    "3.10.1",
    "3.10.3",
    "3.10.4",
    "3.10.5",
    "3.13.1",
    "3.13.5",
    "3.14.1",
    "3.14.2",
    "3.14.4",
    "3.14.5",
)

CMMC_L1_DOMAINS: tuple[str, ...] = (
    "Access Control",
    "Identification and Authentication",
    "Media Protection",
    "Physical Protection",
    "System and Communications Protection",
    "System and Information Integrity",
)


def _l1(
    practice_id: str,
    domain: str,
    title: str,
    description: str,
    wisp_section: str | None = None,
    owner: str = "IT Administration",
) -> ControlDefinition:
    ref = practice_id.split("-", 1)[1]
    return ControlDefinition(
        control_id=practice_id,
        framework=FRAMEWORK_CMMC_L1,
        domain=domain,
        nist_800_171_ref=ref,
        cmmc_practice_id=practice_id,
        wisp_section=wisp_section,
        title=title,
        description=description,
        cmmc_level=1,
        owner=owner,
    )


def _l2(
    practice_id: str,
    domain: str,
    title: str,
    description: str,
    wisp_section: str | None = None,
    owner: str = "Security Officer",
) -> ControlDefinition:
    ref = practice_id.split("-", 1)[1]
    return ControlDefinition(
        control_id=practice_id,
        framework=FRAMEWORK_CMMC_L2,
        domain=domain,
        nist_800_171_ref=ref,
        cmmc_practice_id=practice_id,
        wisp_section=wisp_section,
        title=title,
        description=description,
        cmmc_level=2,
        owner=owner,
    )


def _wisp(
    control_id: str,
    domain: str,
    section: str,
    title: str,
    description: str,
    owner: str = "Security Coordinator",
) -> ControlDefinition:
    # WISP controls are framed by IRS Publication 4557 and the FTC Safeguards Rule,
    # not by a CMMC level, so cmmc_level and CMMC practice IDs stay empty.
    return ControlDefinition(
        control_id=control_id,
        framework=FRAMEWORK_WISP,
        domain=domain,
        nist_800_171_ref=None,
        cmmc_practice_id=None,
        wisp_section=section,
        title=title,
        description=description,
        cmmc_level=None,
        owner=owner,
    )


WISP_CONTROLS: tuple[ControlDefinition, ...] = (
    _wisp(
        "WISP-01",
        "Security Program Governance",
        "Safeguards Rule - Qualified Individual",
        "Designated Qualified Individual / Security Coordinator",
        "Designate a qualified individual responsible for overseeing and implementing the "
        "written information security program and enforcing it, and keep the WISP documented "
        "and approved.",
    ),
    _wisp(
        "WISP-02",
        "Risk Assessment",
        "Safeguards Rule - Risk Assessment",
        "Written Risk Assessment of Customer Information",
        "Identify and assess reasonably foreseeable internal and external risks to the "
        "security, confidentiality, and integrity of customer information in each relevant "
        "area of operations, and evaluate the effectiveness of current safeguards.",
    ),
    _wisp(
        "WISP-03",
        "Employee Management and Training",
        "Employee Management and Training",
        "Security Awareness Training and Policy Acknowledgment",
        "Provide security awareness training to all employees, seasonal staff, and "
        "contractors at onboarding and through regular refreshers, and record WISP policy "
        "acknowledgments.",
        owner="HR / Security Coordinator",
    ),
    _wisp(
        "WISP-04",
        "Employee Management and Training",
        "Employee Management and Training",
        "Employee Management, Screening, and Access Lifecycle",
        "Check references or background of candidates, limit access to customer information "
        "to employees with a business need, and promptly remove access when staff leave or "
        "change roles.",
        owner="HR / Security Coordinator",
    ),
    _wisp(
        "WISP-05",
        "Information Systems",
        "Information Systems - Access Control",
        "Unique User Accounts and Least-Privilege Access Control",
        "Require unique user IDs and strong passwords, prohibit shared accounts, restrict "
        "administrative rights, and review user access periodically.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-06",
        "Information Systems",
        "Information Systems - Authentication",
        "Multi-Factor Authentication",
        "Implement multi-factor authentication (at least two of knowledge, possession, and "
        "inherence factors) for anyone accessing customer information, including email, "
        "tax software, remote access, and cloud storage.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-07",
        "Information Systems",
        "Information Systems - Encryption",
        "Encryption of Customer Information at Rest and in Transit",
        "Encrypt sensitive files, laptops, portable media, and backups, and encrypt customer "
        "information transmitted over external networks, including secure email or portals.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-08",
        "Information Systems",
        "Information Systems - Patch Management",
        "Timely Software Updates and Patch Management",
        "Keep operating systems, browsers, tax software, and security tools updated with "
        "current security patches, preferably through automatic updates.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-09",
        "Information Systems",
        "Information Systems - Malware Protection",
        "Anti-Malware and Endpoint Protection",
        "Install and maintain anti-virus / anti-malware protection on all devices, keep "
        "definitions current, and scan files from external sources.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-10",
        "Information Systems",
        "Information Systems - Network Safeguards",
        "Firewall and Secure Network / Wireless Configuration",
        "Protect the office network with a properly configured firewall, secure Wi-Fi "
        "(WPA2/WPA3, changed default credentials, separate guest network), and secure "
        "remote access such as a VPN.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-11",
        "Information Systems",
        "Information Systems - Backup and Recovery",
        "Encrypted Backups and Recovery Testing",
        "Make regular, encrypted backups of business and client data, store at least one "
        "copy offline or offsite, and periodically test that backups can be restored.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-12",
        "Information Systems",
        "Information Systems - Secure Disposal",
        "Secure Disposal and Retention of Customer Information",
        "Retain customer information only as long as there is a legitimate business or legal "
        "need, and securely dispose of paper and electronic media (shredding, wiping, or "
        "destruction).",
    ),
    _wisp(
        "WISP-13",
        "Information Systems",
        "Information Systems - Physical Safeguards",
        "Physical Safeguards for Paper and Devices",
        "Lock file rooms and cabinets, secure or lock devices when unattended, use a clean "
        "desk practice, and restrict visitor access to areas where customer information is "
        "stored.",
        owner="Office Manager",
    ),
    _wisp(
        "WISP-14",
        "Detecting and Managing System Failures",
        "Detecting and Managing System Failures",
        "Incident Response Plan",
        "Maintain a written incident response plan covering detection, containment, "
        "recovery, client and IRS Stakeholder Liaison / state notification, and "
        "post-incident review.",
    ),
    _wisp(
        "WISP-15",
        "Service Provider Oversight",
        "Safeguards Rule - Service Providers",
        "Service Provider Selection and Oversight",
        "Select service providers (tax software, cloud storage, payroll, IT providers) that "
        "maintain appropriate safeguards, require safeguards by contract, and periodically "
        "oversee their handling of customer information.",
    ),
    _wisp(
        "WISP-16",
        "Monitoring and Testing",
        "Safeguards Rule - Monitoring and Testing",
        "Regular Monitoring and Testing of Safeguards",
        "Regularly monitor systems and logs for unauthorized access and test the "
        "effectiveness of safeguards through periodic reviews, vulnerability scans, or "
        "penetration testing, or continuous monitoring.",
        owner="IT Administration",
    ),
    _wisp(
        "WISP-17",
        "Security Program Governance",
        "Safeguards Rule - Evaluate and Adjust",
        "Annual Review and Program Updates",
        "Evaluate and adjust the program at least annually and in light of changes to "
        "business operations, technology, results of testing and monitoring, or security "
        "incidents.",
    ),
)

CMMC_L1_CONTROLS: tuple[ControlDefinition, ...] = (
    _l1("AC.L1-3.1.1", "Access Control", "Authorized Access Control",
        "Limit system access to authorized users, processes acting on behalf of authorized "
        "users, and devices (including other systems).",
        "Section 5.1 - Authorized Access Control"),
    _l1("AC.L1-3.1.2", "Access Control", "Transaction and Function Control",
        "Limit system access to the types of transactions and functions that authorized "
        "users are permitted to execute.",
        "Section 5.2 - Transaction & Function Control"),
    _l1("AC.L1-3.1.20", "Access Control", "External Connections",
        "Verify and control/limit connections to and use of external information systems.",
        "Section 5.3 - External Connections"),
    _l1("AC.L1-3.1.22", "Access Control", "Control Public Information",
        "Control information posted or processed on publicly accessible information systems.",
        "Section 5.4 - Publicly Accessible Content"),
    _l1("IA.L1-3.5.1", "Identification and Authentication", "Identification",
        "Identify information system users, processes acting on behalf of users, or devices.",
        "Section 6.1 - User & Device Identification"),
    _l1("IA.L1-3.5.2", "Identification and Authentication", "Authentication",
        "Authenticate (or verify) the identities of those users, processes, or devices, as a "
        "prerequisite to allowing access to organizational information systems.",
        "Section 6.2 - Authentication"),
    _l1("MP.L1-3.8.3", "Media Protection", "Media Disposal",
        "Sanitize or destroy information system media containing Federal Contract "
        "Information before disposal or release for reuse.",
        "Section 9.1 - Media Sanitization & Disposal"),
    _l1("PE.L1-3.10.1", "Physical Protection", "Limit Physical Access",
        "Limit physical access to organizational information systems, equipment, and the "
        "respective operating environments to authorized individuals.",
        "Section 10.1 - Physical Access Controls", owner="Facilities / Security"),
    _l1("PE.L1-3.10.3", "Physical Protection", "Escort Visitors",
        "Escort visitors and monitor visitor activity.",
        "Section 10.2 - Visitor Escort & Monitoring", owner="Facilities / Security"),
    _l1("PE.L1-3.10.4", "Physical Protection", "Physical Access Logs",
        "Maintain audit logs of physical access.",
        "Section 10.3 - Physical Access Logs", owner="Facilities / Security"),
    _l1("PE.L1-3.10.5", "Physical Protection", "Manage Physical Access",
        "Control and manage physical access devices.",
        "Section 10.4 - Physical Access Devices", owner="Facilities / Security"),
    _l1("SC.L1-3.13.1", "System and Communications Protection", "Boundary Protection",
        "Monitor, control, and protect organizational communications (i.e., information "
        "transmitted or received by organizational information systems) at the external "
        "boundaries and key internal boundaries of the information systems.",
        "Section 7.1 - Boundary Protection", owner="Network Engineering"),
    _l1("SC.L1-3.13.5", "System and Communications Protection", "Public-Access System Separation",
        "Implement subnetworks for publicly accessible system components that are "
        "physically or logically separated from internal networks.",
        "Section 7.2 - Public Network Separation", owner="Network Engineering"),
    _l1("SI.L1-3.14.1", "System and Information Integrity", "Flaw Remediation",
        "Identify, report, and correct information and information system flaws in a timely "
        "manner.",
        "Section 8.1 - Flaw Remediation & Patching"),
    _l1("SI.L1-3.14.2", "System and Information Integrity", "Malicious Code Protection",
        "Provide protection from malicious code at appropriate locations within "
        "organizational information systems.",
        "Section 8.2 - Malicious Code Protection"),
    _l1("SI.L1-3.14.4", "System and Information Integrity", "Update Malicious Code Protection",
        "Update malicious code protection mechanisms when new releases are available.",
        "Section 8.3 - Malware Definition Updates"),
    _l1("SI.L1-3.14.5", "System and Information Integrity", "System and File Scanning",
        "Perform periodic scans of the information system and real-time scans of files from "
        "external sources as files are downloaded, opened, or executed.",
        "Section 8.4 - Periodic & Real-Time Scanning"),
)

CMMC_L2_CONTROLS: tuple[ControlDefinition, ...] = (
    _l2("AC.L2-3.1.5", "Access Control", "Least Privilege",
        "Employ the principle of least privilege, including for specific security functions "
        "and privileged accounts."),
    _l2("AC.L2-3.1.12", "Access Control", "Control Remote Access",
        "Monitor and control remote access sessions.", owner="Network Engineering"),
    _l2("AU.L2-3.3.1", "Audit and Accountability", "System Auditing",
        "Create and retain system audit logs and records to the extent needed to enable the "
        "monitoring, analysis, investigation, and reporting of unlawful or unauthorized "
        "system activity."),
    _l2("CM.L2-3.4.1", "Configuration Management", "System Baseline Configuration",
        "Establish and maintain baseline configurations and inventories of organizational "
        "systems (including hardware, software, firmware, and documentation) throughout "
        "the respective system development life cycles."),
    _l2("CM.L2-3.4.6", "Configuration Management", "Least Functionality",
        "Employ the principle of least functionality by configuring organizational systems "
        "to provide only essential capabilities."),
    _l2("IA.L2-3.5.3", "Identification and Authentication", "Multifactor Authentication",
        "Use multifactor authentication for local and network access to privileged accounts "
        "and for network access to non-privileged accounts."),
    _l2("IR.L2-3.6.1", "Incident Response", "Incident Handling",
        "Establish an operational incident-handling capability for organizational systems "
        "that includes preparation, detection, analysis, containment, recovery, and user "
        "response activities."),
    _l2("SC.L2-3.13.8", "System and Communications Protection", "Data in Transit Confidentiality",
        "Implement cryptographic mechanisms to prevent unauthorized disclosure of CUI "
        "during transmission unless otherwise protected by alternative physical safeguards.",
        owner="Network Engineering"),
    _l2("SC.L2-3.13.11", "System and Communications Protection", "CUI Encryption",
        "Employ FIPS-validated cryptography when used to protect the confidentiality of CUI."),
)

CORE_CONTROLS: tuple[ControlDefinition, ...] = (
    *WISP_CONTROLS,
    *CMMC_L1_CONTROLS,
    *CMMC_L2_CONTROLS,
)


def controls_for_framework(framework: str) -> tuple[ControlDefinition, ...]:
    """Return catalog controls whose framework label matches exactly."""
    return tuple(c for c in CORE_CONTROLS if c.framework == framework)
