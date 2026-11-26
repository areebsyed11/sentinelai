"""Authentic MITRE ATT&CK Enterprise techniques and real NVD CVE descriptions for SentinelAI RAG.

All entries reflect real MITRE ATT&CK v15/v16 technique IDs and real public NVD CVE records
used in defensive SOC triage and cybersecurity education.
"""

from __future__ import annotations

from typing import Any, Dict, List

MITRE_ATTACK_TECHNIQUES: List[Dict[str, Any]] = [
    {
        "doc_id": "T1110",
        "source_type": "mitre_attack",
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "platforms": ["Windows", "Linux", "Identity Provider", "Network"],
        "description": (
            "Adversaries may use brute force techniques to gain access to accounts when passwords "
            "are unknown or when password hashes are obtained. Indicators include rapid failed authentication "
            "attempts (Windows Event 4625, SSH Failed password, VPN auth failures) from external or anomalous IPs."
        ),
        "detection": (
            "Monitor authentication logs for high-frequency failed logins targeting single or multiple accounts, "
            "especially followed by a successful login (Event 4624) from the same source IP."
        ),
        "mitigation": "Enforce MFA, account lockout policies, IP reputation filtering, and strong password policies.",
    },
    {
        "doc_id": "T1110.001",
        "source_type": "mitre_attack",
        "technique_id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "platforms": ["Windows", "Linux", "SaaS", "Network"],
        "description": (
            "Adversaries systematically guess passwords against a specific user or administrative account "
            "over RDP, SSH, or VPN portals to achieve unauthorized interactive login."
        ),
        "detection": (
            "Track repeated Event ID 4625 or RDP/VPN login failures against a single username or critical server "
            "such as a Domain Controller."
        ),
        "mitigation": "Disable exposed RDP/SSH to the internet, enforce VPN + MFA, and alert on lockout spikes.",
    },
    {
        "doc_id": "T1110.003",
        "source_type": "mitre_attack",
        "technique_id": "T1110.003",
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "platforms": ["Windows", "Azure AD", "Identity Provider", "SaaS"],
        "description": (
            "Adversaries use a single or small list of commonly used passwords against many different user accounts "
            "to avoid triggering single-account lockout thresholds."
        ),
        "detection": (
            "Correlate failed authentication events across multiple distinct usernames from the same source IP "
            "or distributed proxy pool within a short time window."
        ),
        "mitigation": "Implement smart lockout, ban common passwords, enforce phishing-resistant MFA.",
    },
    {
        "doc_id": "T1110.004",
        "source_type": "mitre_attack",
        "technique_id": "T1110.004",
        "name": "Brute Force: Credential Stuffing",
        "tactic": "Credential Access",
        "platforms": ["Identity Provider", "SaaS", "Network"],
        "description": (
            "Adversaries use credentials breached from external services and test them automatically against "
            "corporate VPN, SSO, or email portals."
        ),
        "detection": (
            "Look for bursts of failed logins from known Tor exit nodes or residential proxy infrastructure "
            "followed by successful login and immediate access to sensitive resources."
        ),
        "mitigation": "Require MFA, monitor dark-web credential leaks, block known anonymizer exit nodes.",
    },
    {
        "doc_id": "T1078",
        "source_type": "mitre_attack",
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation / Defense Evasion",
        "platforms": ["Windows", "Linux", "SaaS", "Identity Provider"],
        "description": (
            "Adversaries obtain and abuse credentials of existing accounts to gain initial access, maintain persistence, "
            "or evade detection. Often manifests as anomalous logins, impossible travel, or service accounts used interactively."
        ),
        "detection": (
            "Compare login geolocation, device fingerprint, login hours, and account type (e.g., non-interactive service "
            "accounts logging in via RDP) against historical user baselines. Verify legitimate corporate VPN/travel context."
        ),
        "mitigation": "Enforce conditional access, restrict interactive logon for service accounts, monitor impossible travel.",
    },
    {
        "doc_id": "T1078.002",
        "source_type": "mitre_attack",
        "technique_id": "T1078.002",
        "name": "Valid Accounts: Domain Accounts",
        "tactic": "Privilege Escalation / Defense Evasion / Initial Access",
        "platforms": ["Windows", "Active Directory"],
        "description": (
            "Adversaries compromise Active Directory domain user or service accounts to access critical servers "
            "such as database servers, HR/payroll systems, or domain controllers."
        ),
        "detection": (
            "Alert on domain service accounts (e.g., svc_backup) authenticating interactively (Logon Type 2 or 10) "
            "from developer workstations or outside approved maintenance windows."
        ),
        "mitigation": "Use Group Managed Service Accounts (gMSA) and deny interactive RDP logon for service accounts.",
    },
    {
        "doc_id": "T1078.004",
        "source_type": "mitre_attack",
        "technique_id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access / Persistence",
        "platforms": ["SaaS", "Office 365", "Identity Provider"],
        "description": (
            "Adversaries abuse compromised cloud or email identities (e.g., executive M365 accounts) from foreign IPs "
            "or proxy services, often followed by inbox rule manipulation or data exfiltration."
        ),
        "detection": (
            "Detect impossible travel across countries within minutes when not explained by corporate split-tunnel VPN, "
            "especially combined with mailbox forwarding rules or anomalous OAuth grants."
        ),
        "mitigation": "Require FIDO2/hardware MFA for executives and alert on impossible travel + mailbox rule changes.",
    },
    {
        "doc_id": "T1566",
        "source_type": "mitre_attack",
        "technique_id": "T1566",
        "name": "Phishing",
        "tactic": "Initial Access",
        "platforms": ["Windows", "macOS", "SaaS", "Office 365"],
        "description": (
            "Adversaries send deceptive emails with malicious attachments or credential-harvesting links "
            "to trick users into executing code or disclosing corporate credentials."
        ),
        "detection": (
            "Correlate email gateway alerts, proxy/DNS visits to newly registered lookalike domains, archive extraction, "
            "and suspicious child processes spawned from Office, Outlook, or archive tools."
        ),
        "mitigation": "Email authentication (DMARC/DKIM), URL sandboxing, attachment blocking, user awareness training.",
    },
    {
        "doc_id": "T1566.001",
        "source_type": "mitre_attack",
        "technique_id": "T1566.001",
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "platforms": ["Windows", "macOS"],
        "description": (
            "Adversaries attach malicious archives (.zip, .rar), documents with macros, or LNK/HTA droppers to targeted emails. "
            "Opening the attachment spawns living-off-the-land binaries such as mshta.exe, powershell.exe, or cmd.exe."
        ),
        "detection": (
            "Monitor process creation trees where explorer.exe, outlook.exe, winrar.exe, or winword.exe spawns "
            "mshta.exe, wscript.exe, cmd.exe, or powershell.exe followed by outbound network connections."
        ),
        "mitigation": "Block high-risk attachment types (.hta, .lnk, double-extension archives) and patch archive utilities.",
    },
    {
        "doc_id": "T1566.002",
        "source_type": "mitre_attack",
        "technique_id": "T1566.002",
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "platforms": ["Windows", "SaaS", "Web"],
        "description": (
            "Adversaries send links to spoofed login portals (typosquatted domains such as micros0ft-login-portal) "
            "to harvest credentials or session tokens."
        ),
        "detection": (
            "Inspect DNS and web proxy logs for visits to typosquatted or newly registered domains, check whether "
            "HTTP POST credential submission was allowed or blocked, and verify subsequent authentication logs."
        ),
        "mitigation": "Web proxy category blocking, DNS filtering, phishing-resistant MFA (WebAuthn/FIDO2).",
    },
    {
        "doc_id": "T1204.002",
        "source_type": "mitre_attack",
        "technique_id": "T1204.002",
        "name": "User Execution: Malicious File",
        "tactic": "Execution",
        "platforms": ["Windows", "macOS"],
        "description": (
            "Adversaries rely upon a user opening a malicious file (e.g., Invoice_Q4_Urgent.pdf.zip or RAR archive) "
            "to trigger script execution or exploit an archive/document vulnerability."
        ),
        "detection": (
            "Correlate file downloads from browser/email clients in Downloads or Temp directories with immediate "
            "child script execution (mshta.exe, powershell.exe, curl.exe)."
        ),
        "mitigation": "Application allowlisting, Mark-of-the-Web enforcement, Attack Surface Reduction rules.",
    },
    {
        "doc_id": "T1218.005",
        "source_type": "mitre_attack",
        "technique_id": "T1218.005",
        "name": "System Binary Proxy Execution: Mshta",
        "tactic": "Defense Evasion",
        "platforms": ["Windows"],
        "description": (
            "Adversaries abuse mshta.exe (Microsoft HTML Application host) to execute malicious VBScript/JScript "
            "or download remote payloads while bypassing application controls."
        ),
        "detection": (
            "Alert whenever mshta.exe executes files from Temp/Downloads or fetches remote HTTP/HTTPS URLs."
        ),
        "mitigation": "Block mshta.exe via AppLocker/WDAC for standard business users.",
    },
    {
        "doc_id": "T1059.001",
        "source_type": "mitre_attack",
        "technique_id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "platforms": ["Windows"],
        "description": (
            "Adversaries abuse PowerShell to execute commands, download payloads (Invoke-WebRequest, IEX, DownloadString), "
            "run obfuscated Base64 encoded commands (-enc, -EncodedCommand, -w hidden, -nop), or perform reconnaissance. "
            "Note: IT administrators legitimately use signed PowerShell scripts during approved maintenance windows."
        ),
        "detection": (
            "Inspect Sysmon Event ID 1 and PowerShell ScriptBlock Logging (Event ID 4104) for -EncodedCommand, "
            "-WindowStyle Hidden, Invoke-WebRequest/IEX, and verify user role, script signature, and change tickets."
        ),
        "mitigation": "Enable Constrained Language Mode, PowerShell ScriptBlock Logging, AMSI, and code signing.",
    },
    {
        "doc_id": "T1027",
        "source_type": "mitre_attack",
        "technique_id": "T1027",
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "platforms": ["Windows", "Linux", "macOS"],
        "description": (
            "Adversaries encode or obfuscate command lines (such as Base64-encoded PowerShell payloads) "
            "to hide malicious URLs, download cradles, or credential dumping instructions from static rules."
        ),
        "detection": (
            "Decode Base64 command arguments and inspect ScriptBlock logs for hidden URLs or execution primitives; "
            "distinguish malicious external downloaders from signed internal administrative scripts."
        ),
        "mitigation": "Enable deep script inspection, AMSI integration, and behavioral EDR monitoring.",
    },
    {
        "doc_id": "T1105",
        "source_type": "mitre_attack",
        "technique_id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "platforms": ["Windows", "Linux"],
        "description": (
            "Adversaries transfer tools, second-stage payloads, or scripts from an external system into a compromised host "
            "using PowerShell Invoke-WebRequest, certutil, bitsadmin, or curl."
        ),
        "detection": (
            "Correlate endpoint process launches containing web download arguments with outbound DNS/HTTP requests "
            "to newly registered or low-reputation external domains."
        ),
        "mitigation": "Restrict egress traffic from user workstations, block uncategorized domains, monitor LOLBins.",
    },
    {
        "doc_id": "T1053.005",
        "source_type": "mitre_attack",
        "technique_id": "T1053.005",
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence / Privilege Escalation",
        "platforms": ["Windows"],
        "description": (
            "Adversaries abuse Windows Task Scheduler (schtasks.exe or Register-ScheduledTask) to maintain persistent "
            "execution of downloaded payloads across reboots."
        ),
        "detection": (
            "Monitor Event ID 4698 and schtasks.exe /create process creation events, especially pointing to scripts "
            "in AppData, Temp, or ProgramData."
        ),
        "mitigation": "Restrict scheduled task creation privileges and audit newly created tasks.",
    },
    {
        "doc_id": "T1003.001",
        "source_type": "mitre_attack",
        "technique_id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "platforms": ["Windows"],
        "description": (
            "Adversaries attempt to access credential material stored in the Local Security Authority Subsystem Service "
            "(lsass.exe) process memory using tools like Mimikatz, comsvcs.dll MiniDump, or PowerShell memory readers."
        ),
        "detection": (
            "Monitor Sysmon Event ID 10 (ProcessAccess to lsass.exe) and PowerShell commands referencing "
            "sekurlsa, lsass, MiniDump, or Invoke-Mimikatz."
        ),
        "mitigation": "Enable Credential Guard, LSA Protection (RunAsPPL), and restrict Debug Privileges.",
    },
    {
        "doc_id": "T1505.003",
        "source_type": "mitre_attack",
        "technique_id": "T1505.003",
        "name": "Server Software Component: Web Shell",
        "tactic": "Persistence",
        "platforms": ["Windows", "Linux", "Web"],
        "description": (
            "Adversaries exploit public-facing web applications or gateways to plant a web shell, causing web server "
            "worker processes (w3wp.exe, nginx, apache2) to spawn interactive shells (cmd.exe, powershell.exe, bash)."
        ),
        "detection": (
            "High-fidelity detection: web server worker process (w3wp.exe / httpd) spawning cmd.exe or powershell.exe "
            "followed by credential access or outbound C2 beacons."
        ),
        "mitigation": "Patch internet-facing servers immediately, deploy WAF, restrict web server service permissions.",
    },
    {
        "doc_id": "T1190",
        "source_type": "mitre_attack",
        "technique_id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "platforms": ["Windows", "Linux", "Network"],
        "description": (
            "Adversaries exploit software vulnerabilities (CVEs) in internet-facing web servers, VPN appliances, "
            "or edge gateways to gain initial code execution inside the corporate network."
        ),
        "detection": (
            "Correlate abnormal HTTP requests against internet-facing servers with asset CVE exposure inventory "
            "and subsequent anomalous child processes on the server."
        ),
        "mitigation": "Timely vulnerability patching, virtual patching via WAF, network segmentation.",
    },
    {
        "doc_id": "T1087.002",
        "source_type": "mitre_attack",
        "technique_id": "T1087.002",
        "name": "Account Discovery: Domain Account",
        "tactic": "Discovery",
        "platforms": ["Windows", "Active Directory"],
        "description": (
            "Adversaries enumerate Active Directory users, groups, and privileged accounts using PowerShell "
            "(Get-ADUser, Get-ADGroupMember) or net.exe to map targets for lateral movement."
        ),
        "detection": (
            "Monitor PowerShell and command-line execution of AD enumeration cmdlets by non-admin or junior users "
            "outside authorized support tickets."
        ),
        "mitigation": "Apply least privilege on AD read permissions and monitor anomalous LDAP/AD queries.",
    },
    {
        "doc_id": "T1482",
        "source_type": "mitre_attack",
        "technique_id": "T1482",
        "name": "Domain Trust Discovery",
        "tactic": "Discovery",
        "platforms": ["Windows", "Active Directory"],
        "description": (
            "Adversaries run utilities such as nltest /domain_trusts or PowerShell trust queries to gather "
            "Active Directory domain and forest trust relationships."
        ),
        "detection": (
            "Alert on nltest.exe /domain_trusts executed from user workstations without an associated IT ticket."
        ),
        "mitigation": "Monitor built-in discovery tools and audit domain trust configurations.",
    },
    {
        "doc_id": "T1114.003",
        "source_type": "mitre_attack",
        "technique_id": "T1114.003",
        "name": "Email Collection: Email Forwarding Rule",
        "tactic": "Collection",
        "platforms": ["Office 365", "SaaS"],
        "description": (
            "After compromising a mailbox, adversaries create hidden inbox forwarding or auto-delete rules "
            "to silently exfiltrate sensitive emails to an attacker-controlled external address."
        ),
        "detection": (
            "Correlate suspicious or impossible-travel logins with New-InboxRule / Set-InboxRule audit events "
            "forwarding messages to external domains."
        ),
        "mitigation": "Disable external auto-forwarding by default and alert on executive mailbox rule modifications.",
    },
    {
        "doc_id": "T1041",
        "source_type": "mitre_attack",
        "technique_id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "platforms": ["Windows", "Linux", "Network"],
        "description": (
            "Adversaries steal sensitive corporate files, archives, or database dumps by transmitting them "
            "over an established HTTP/HTTPS command-and-control channel to an external server."
        ),
        "detection": (
            "Detect large outbound HTTP POST/PUT transfers or curl uploads to uncategorized or malicious external IPs "
            "immediately following archive creation or database export commands."
        ),
        "mitigation": "Data Loss Prevention (DLP), egress filtering, TLS inspection on proxy gateways.",
    },
    {
        "doc_id": "T1021.001",
        "source_type": "mitre_attack",
        "technique_id": "T1021.001",
        "name": "Remote Services: Remote Desktop Protocol",
        "tactic": "Lateral Movement",
        "platforms": ["Windows"],
        "description": (
            "Adversaries use Valid Accounts to log into remote servers via RDP (TCP/3389, Logon Type 10) "
            "to pivot laterally from workstations to high-value servers like database or HR hosts."
        ),
        "detection": (
            "Monitor internal TCP/3389 connections and Event 4624 Logon Type 10 from standard workstations "
            "to critical production servers, especially using service accounts."
        ),
        "mitigation": "Restrict RDP access to jump hosts, enforce NLA and MFA, segment server VLANs.",
    },
    {
        "doc_id": "T1046",
        "source_type": "mitre_attack",
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "platforms": ["Windows", "Linux", "Network"],
        "description": (
            "Rapid port scanning and service probing across internal servers to identify open ports and services. "
            "Frequently generated as a benign false positive by authorized vulnerability scanners (e.g., Nessus/Qualys) "
            "during scheduled audit windows."
        ),
        "detection": (
            "Check source IP against authorized security scanner asset inventory and scheduled audit windows "
            "before escalating port scans or auth probes as malicious."
        ),
        "mitigation": "Maintain an up-to-date allowlist of authorized vulnerability scanner hosts and schedules.",
    },
    {
        "doc_id": "T1071.001",
        "source_type": "mitre_attack",
        "technique_id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "platforms": ["Windows", "Linux", "Network"],
        "description": (
            "Adversaries communicate with C2 infrastructure over standard HTTP/HTTPS traffic to blend in "
            "with normal web browsing, often exhibiting periodic beaconing to malicious or newly registered domains."
        ),
        "detection": (
            "Analyze proxy and firewall logs for periodic HTTPS beacons, suspicious user-agents, or outbound "
            "connections from server processes to known malicious IP/domain IOCs."
        ),
        "mitigation": "Deploy DNS/proxy reputation filtering and inspect anomalous outbound server connections.",
    },
]

CVE_DESCRIPTIONS: List[Dict[str, Any]] = [
    {
        "doc_id": "CVE-2023-38831",
        "source_type": "cve",
        "cve_id": "CVE-2023-38831",
        "cvss_score": 7.8,
        "severity": "high",
        "affected_product": "RARLAB WinRAR before 6.23",
        "related_mitre": ["T1566.001", "T1204.002"],
        "description": (
            "WinRAR prior to 6.23 allows attackers to execute arbitrary code when a user attempts to view "
            "a benign-looking file (e.g., PDF or JPG) inside a specially crafted ZIP/RAR archive containing "
            "a trailing space folder and hidden executable/script."
        ),
        "remediation": "Upgrade WinRAR to version 6.23 or later immediately and inspect archive extraction logs.",
    },
    {
        "doc_id": "CVE-2024-3400",
        "source_type": "cve",
        "cve_id": "CVE-2024-3400",
        "cvss_score": 10.0,
        "severity": "critical",
        "affected_product": "Palo Alto Networks PAN-OS GlobalProtect / Internet-facing Web Gateway",
        "related_mitre": ["T1190", "T1505.003"],
        "description": (
            "A command injection vulnerability in internet-facing gateway telemetry allows an unauthenticated attacker "
            "to execute arbitrary code with elevated privileges, often followed by web shell deployment, "
            "credential dumping, and outbound C2 beaconing."
        ),
        "remediation": "Apply vendor hotfix immediately, audit edge server processes for web shells, rotate exposed credentials.",
    },
    {
        "doc_id": "CVE-2023-4966",
        "source_type": "cve",
        "cve_id": "CVE-2023-4966",
        "cvss_score": 9.4,
        "severity": "critical",
        "affected_product": "Citrix NetScaler ADC / NetScaler Gateway (Citrix Bleed)",
        "related_mitre": ["T1190", "T1078"],
        "description": (
            "Sensitive information disclosure vulnerability allowing attackers to hijack valid authenticated session tokens "
            "from VPN gateways, bypassing MFA and appearing as anomalous valid-account logins from foreign IPs."
        ),
        "remediation": "Patch NetScaler Gateway, terminate all active sessions, and force token revocation.",
    },
    {
        "doc_id": "CVE-2024-21413",
        "source_type": "cve",
        "cve_id": "CVE-2024-21413",
        "cvss_score": 9.8,
        "severity": "critical",
        "affected_product": "Microsoft Outlook (Moniker Link)",
        "related_mitre": ["T1566.002", "T1566.001"],
        "description": (
            "Microsoft Outlook remote code execution and NTLM credential leak vulnerability triggered via crafted "
            "hyperlink monikers in phishing emails that bypass Protected View."
        ),
        "remediation": "Apply Microsoft February 2024+ security updates and block outbound SMB/445 traffic.",
    },
    {
        "doc_id": "CVE-2023-36884",
        "source_type": "cve",
        "cve_id": "CVE-2023-36884",
        "cvss_score": 8.3,
        "severity": "high",
        "affected_product": "Microsoft Office and Windows HTML",
        "related_mitre": ["T1566.001", "T1218.005"],
        "description": (
            "Remote code execution vulnerability in Office and Windows HTML processing exploited in spearphishing "
            "campaigns using crafted documents that invoke mshta.exe or remote scripts."
        ),
        "remediation": "Apply Windows/Office cumulative security updates and enforce BlockAllOfficeApplicationsFromCreatingChildProcesses ASR rule.",
    },
    {
        "doc_id": "CVE-2021-34527",
        "source_type": "cve",
        "cve_id": "CVE-2021-34527",
        "cvss_score": 8.8,
        "severity": "high",
        "affected_product": "Windows Print Spooler (PrintNightmare)",
        "related_mitre": ["T1078.002", "T1059.001"],
        "description": (
            "Windows Print Spooler remote code execution and local privilege escalation vulnerability abused "
            "after initial credential compromise to escalate from standard user to SYSTEM on application or domain servers."
        ),
        "remediation": "Disable Print Spooler on Domain Controllers and application servers; enforce Point and Print restrictions.",
    },
    {
        "doc_id": "CVE-2023-23397",
        "source_type": "cve",
        "cve_id": "CVE-2023-23397",
        "cvss_score": 9.8,
        "severity": "critical",
        "affected_product": "Microsoft Outlook for Windows",
        "related_mitre": ["T1566", "T1114.003"],
        "description": (
            "Zero-click Outlook privilege escalation vulnerability triggered by a specially crafted email reminder "
            "that forces NTLM authentication to an attacker-controlled server, enabling credential theft."
        ),
        "remediation": "Patch Microsoft Outlook, block outbound TCP/445, and audit executive mailbox rules.",
    },
    {
        "doc_id": "CVE-2024-21887",
        "source_type": "cve",
        "cve_id": "CVE-2024-21887",
        "cvss_score": 9.1,
        "severity": "critical",
        "affected_product": "Ivanti Connect Secure / Policy Secure VPN",
        "related_mitre": ["T1190", "T1059.001"],
        "description": (
            "Command injection vulnerability in VPN web components enabling remote code execution, "
            "credential harvesting, and persistent script deployment."
        ),
        "remediation": "Apply Ivanti security patches, reset VPN appliance, and revoke all local/domain tokens.",
    },
    {
        "doc_id": "CVE-2023-27997",
        "source_type": "cve",
        "cve_id": "CVE-2023-27997",
        "cvss_score": 9.8,
        "severity": "critical",
        "affected_product": "Fortinet FortiOS SSL-VPN",
        "related_mitre": ["T1190", "T1110"],
        "description": (
            "Heap-based buffer overflow in SSL-VPN allowing pre-authentication remote code execution "
            "frequently probed alongside brute-force and credential stuffing waves."
        ),
        "remediation": "Upgrade FortiOS SSL-VPN firmware and monitor VPN auth logs for exploit spikes.",
    },
    {
        "doc_id": "CVE-2020-1472",
        "source_type": "cve",
        "cve_id": "CVE-2020-1472",
        "cvss_score": 10.0,
        "severity": "critical",
        "affected_product": "Microsoft Windows Netlogon (Zerologon)",
        "related_mitre": ["T1110", "T1003.001"],
        "description": (
            "Cryptographic authentication bypass in Netlogon allowing attackers with network access to a Domain Controller "
            "to compromise domain administrator credentials rapidly."
        ),
        "remediation": "Enforce Netlogon secure channel enforcement mode on all Domain Controllers.",
    },
    {
        "doc_id": "CVE-2022-30190",
        "source_type": "cve",
        "cve_id": "CVE-2022-30190",
        "cvss_score": 7.8,
        "severity": "high",
        "affected_product": "Microsoft Windows Support Diagnostic Tool (Follina)",
        "related_mitre": ["T1566.001", "T1059.001"],
        "description": (
            "Remote code execution via MSDT URL protocol invoked from malicious Office documents or phishing attachments, "
            "commonly launching hidden PowerShell download cradles."
        ),
        "remediation": "Apply Microsoft security patches and disable the MSDT URL protocol handler.",
    },
    {
        "doc_id": "CVE-2024-38077",
        "source_type": "cve",
        "cve_id": "CVE-2024-38077",
        "cvss_score": 9.8,
        "severity": "critical",
        "affected_product": "Windows Remote Desktop Licensing Service (MadLicense)",
        "related_mitre": ["T1021.001", "T1110.001"],
        "description": (
            "Pre-authentication remote code execution vulnerability affecting Windows servers exposing Remote Desktop "
            "services without network segmentation."
        ),
        "remediation": "Install Windows July 2024+ patches and disable RD Licensing where unused.",
    },
]
