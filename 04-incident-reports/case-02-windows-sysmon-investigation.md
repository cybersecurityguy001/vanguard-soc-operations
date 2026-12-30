# Incident Report — Case 02: Windows Endpoint Sysmon Telemetry & Active Directory Reconnaissance Investigation

| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-2026-002` (Jira Ticket: `KAN-7`) |
| **Date / Time (UTC)** | `2026-12-30 06:42:48 UTC` |
| **Severity / Priority** | High (`Wazuh Severity Level 10–11` / `P2`) |
| **Incident Classification** | Execution & Discovery — Obfuscated PowerShell & Active Directory Enumeration |
| **MITRE ATT&CK Mapping** | `TA0002` / `T1059.001` (PowerShell) & `TA0007` / `T1087.002` (Domain Account Discovery) |
| **Affected Assets** | `win10-ws-01.vanguard.local` (`10.20.2.30`, Agent `003`) & `WIN-5TMNTBQP9GI.vanguard.local` (`10.20.2.10`, Agent `004`) |
| **Telemetry & SIEM Stack** | Microsoft Sysmon v15.31 (`SwiftOnSecurity` XML) -> Wazuh Agent `v4.9.2-1` -> Cloud Wazuh SIEM (`100.93.207.40`) |
| **Disposition** | **True Positive (Adversary Simulation)** — Escalated, Triaged via Python SOAR & Contained (`KAN-7`) |

---

## 1. Executive Summary
To establish deep endpoint visibility across the simulated **Vanguard FinTech Ltd. (`vanguard.local`)** Windows infrastructure, a Windows Server 2022 Active Directory Domain Controller (`WIN-5TMNTBQP9GI` / `10.20.2.10`) and a domain-joined Windows 10 Enterprise workstation (`win10-ws-01` / `10.20.2.30`) were instrumented with **Microsoft Sysmon v15.31** (`SwiftOnSecurity` configuration) and **Wazuh Agent `v4.9.2-1`**, streaming `Microsoft-Windows-Sysmon/Operational` eventchannel telemetry across the `suricata-gw-01` Tailscale NAT bridge to the Cloud Wazuh SIEM (`100.93.207.40`).

During post-compromise adversary emulation on `win10-ws-01`, the endpoint executed a Base64-encoded PowerShell payload (`powershell.exe -EncodedCommand`) followed immediately by Active Directory privileged group and Domain Controller discovery (`net group "Domain Admins" /domain` and `nltest /dclist:vanguard.local`). Custom Wazuh detection **Rules `100301` (Level `11`)** and **`100302` (Level `10`)** parsed the full Sysmon Event ID 1 (`ProcessCreate`) process tree, parent-child lineage, and SHA-256 binary hashes, triggering **`03-python-soar-automation/alert_enricher.py`** to enrich threat context and provision Jira incident ticket **`KAN-7`**.

---

## 2. Attack & Telemetry Architecture

```text
[win10-ws-01.vanguard.local (10.20.2.30)] ──(AD LDAP/RPC Query)──> [WIN-5TMNTBQP9GI AD DC (10.20.2.10)]
       │  • Sysmon v15.31 (Event ID 1: ProcessCreate)
       │  • Wazuh Agent v4.9.2-1 (Agent ID 003)
       ▼
[Inline Gateway: suricata-gw-01 (10.20.2.254 -> Tailscale 100.75.191.5)]
       │  • IPv4 Forwarding + MASQUERADE NAT over WireGuard
       ▼
[Cloud Wazuh SIEM Manager (100.93.207.40)]
       ├──> Custom Rule 100301 (Level 11 — T1059.001 Encoded PowerShell)
       ├──> Custom Rule 100302 (Level 10 — T1087.002 AD Domain Recon)
       └──> Python SOAR (alert_enricher.py) -> Jira Ticket KAN-7 -> Containment Approved
```

---

## 3. Detection & Forensic Process Analysis

### Sysmon Process Lineage (`Event ID 1 — ProcessCreate`)
* **Triggering Rule:** Custom Wazuh **Rule `100302` (Level `10`)** — *Sysmon: Active Directory Privileged Group & Domain Controller Reconnaissance on `win10-ws-01.vanguard.local`*.
* **Parent Process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (`ParentProcessId: 6816`, User: `VANGUARD\Administrator`, Integrity: `High`).
* **Child Process Chain:**
  1. `C:\Windows\System32\net.exe` (`PID 196`) -> CommandLine: `"C:\Windows\system32\net.exe" group "Domain Admins" /domain` (`SHA256: E9739D544EE0D428696036CBD656C41DCC505B67CC43DBA7C6BEC4E3959282AC`).
  2. `C:\Windows\System32\net1.exe` (`PID 6928`) -> CommandLine: `C:\Windows\system32\net1 group "Domain Admins" /domain` (`SHA256: FFC30745BE3B6C2771FC4B2993CFF50B5226B271C412467E97B1DC1086DEA888`).
  3. `C:\Windows\System32\nltest.exe` -> CommandLine: `nltest /dclist:vanguard.local` (enumerated PDC `WIN-5TMNTBQP9GI.vanguard.local`).
* **Triage Assessment:** Native Windows Security logging without Sysmon lacks full parent-child GUID correlation and command-line visibility for child processes (`net.exe` -> `net1.exe`). Correlating Base64-encoded PowerShell execution (`T1059.001`) immediately preceding `Domain Admins` and Domain Controller discovery (`T1087.002`) under an administrative session confirmed hands-on-keyboard post-exploitation reconnaissance.

---

## 4. SOAR Enrichment & Containment Actions
1. **Automated SOAR Triage (`03-python-soar-automation/alert_enricher.py`):** Ingested `Rule 100302` from `/var/ossec/logs/alerts/alerts.json`, appended threat intelligence context, and created Jira incident ticket **`KAN-7`**.
2. **Human-in-the-Loop Containment Gate:** Analyst selected Action `[1] Approve Containment`, logging **`APPROVED_CONTAINMENT_BLOCK`** to Jira ticket **`KAN-7`** and archiving the structured JSON evidence artifact (`sample-enriched-alert.json`).
3. **Hardening & Remediation Recommendations:**
   * Enforce PowerShell **Constrained Language Mode (CLM)** and **Script Block Logging (Event ID 4104)** via Group Policy across `vanguard.local`.
   * Restrict local administrator privileges on tier-2 workstations (`win10-ws-01`) and implement **Protected Users** security group membership for `VANGUARD\Administrator` to prevent credential caching.
   * Deploy Sysmon Event ID 10 (`ProcessAccess`) rules targeting `lsass.exe` memory reads (`MITRE T1003.001`) to detect follow-on credential dumping.

---

## 5. Investigation Evidence & Artifacts

### A. Active Directory (`vanguard.local`) & Sysmon Endpoint Onboarding
![Windows Server 2022 AD DC Promoted](../assets/screenshots/15a-case2-ad-dc-vanguard-local.png)
![Windows 10 Enterprise Joined to VANGUARD](../assets/screenshots/15b-case2-win10-domain-joined.png)
![Sysmon64 & WazuhSvc Running on win10-ws-01](../assets/screenshots/15c-case2-win10-sysmon-wazuh.png)
![Sysmon64 & WazuhSvc Running on AD DC](../assets/screenshots/15d-case2-addc-sysmon-wazuh.png)
![All Windows & Linux Agents Active in Wazuh](../assets/screenshots/15e-case2-wazuh-windows-agents-active.png)

### B. Adversary Simulation Execution (`win10-ws-01`)
![Encoded PowerShell & AD Reconnaissance Execution](../assets/screenshots/16a-case2-win10-sysmon-attack-sim.png)

### C. Cloud Wazuh SIEM Sysmon Detection (`Rule 100302` — Level `10`)
![Wazuh Threat Hunting Sysmon Alert Rule 100302](../assets/screenshots/16b-case2-wazuh-sysmon-alerts.png)

### D. Python SOAR Decision Gate & Jira Incident Ticket (`KAN-7`)
![Python SOAR Terminal Execution & KAN-7 Creation](../assets/screenshots/16c-case2-soar-hitl-terminal.png)
![Jira Ticket KAN-7 Triage Description](../assets/screenshots/16d-case2-jira-ticket.png)
![Jira Ticket KAN-7 Logged Analyst Decision](../assets/screenshots/16e-case2-jira-analyst-decision.png)
