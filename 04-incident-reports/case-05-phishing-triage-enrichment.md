# Incident Report — Case 05: Spear-Phishing Email Header Forensics & Automated IOC Enrichment

| Field | Details |
| :--- | :--- |
| **Incident ID** | `INC-2026-005` (Jira Ticket: `KAN-8`) |
| **Date / Time (UTC)** | `2026-12-30 09:00:39 UTC` |
| **Severity / Priority** | High (`P2` — Confirmed Malicious Payload & Spoofed Domain) |
| **Incident Classification** | Initial Access — Spear-Phishing Attachment & Credential-Harvesting Link |
| **MITRE ATT&CK Mapping** | `TA0001` / `T1566.001` (Spearphishing Attachment) & `T1566.002` (Spearphishing Link) |
| **Targeted Recipient** | `finance@vanguard.local` (Vanguard FinTech Treasury & Accounts) |
| **Originating Relay IP** | `185.220.101.1` (`srv-outbound04.mail-relay-alerts.xyz` — `DE`, ISP: `Artikel10 e.V.`) |
| **Disposition** | **True Positive** — Message Quarantined, IOCs Blocked & Ticket Closed (`KAN-8`) |

---

## 1. Executive Summary
On `2026-12-30`, an urgent wire-settlement spear-phishing email (`[URGENT] Overdue Q4 Wire Settlement #INV-9042 - Immediate Verification Required`) targeting **`finance@vanguard.local`** was submitted for Tier-1/Tier-2 SOC investigation (`03-python-soar-automation/samples/urgent_wire_invoice.eml`).

Using **`03-python-soar-automation/phishing_triage.py`**, the SOC extracted raw SMTP routing headers, verified cryptographic email authentication failures (**`SPF=FAIL`**, **`DKIM=FAIL`**, **`DMARC=FAIL`**), identified a spoofed `From` vs. `Reply-To` / `Return-Path` mismatch, and extracted three high-risk Indicators of Compromise (IOCs): originating mail relay IP **`185.220.101.1`**, credential-harvesting URL **`http://vanguard-billing-verify.tk`**, and double-extension executable attachment **`Invoice_INV9042.pdf.exe`**. Automated threat intelligence queries against **AbuseIPDB** (`100/100` abuse confidence score) and **VirusTotal v3** (`66` security vendors flagging the attachment SHA-256 as malicious) confirmed a high-confidence phishing campaign, provisioning Jira incident ticket **`KAN-8`** and executing mailbox quarantine and IOC blocklisting.

---

## 2. Email Header Forensics & Authentication Breakdown

```text
[External Relay: 185.220.101.1 (srv-outbound04.mail-relay-alerts.xyz)]
       │  • Return-Path: <billing-notice@mail-relay-alerts.xyz>
       │  • Spoofed From: "Vanguard Treasury & Accounts" <accounts@vanguard-corp.com>
       │  • Reply-To: <settlement-verify@vanguard-billing-verify.tk>
       ▼
[Vanguard MX Gateway: mx1.vanguard.local (10.20.2.15)]
       ├──> SPF   : FAIL (185.220.101.1 not authorized for vanguard-corp.com)
       ├──> DKIM  : FAIL (Signature verification failed)
       └──> DMARC : FAIL (p=REJECT policy violated; domain alignment mismatch)
```

| Header Field | Observed Value | Forensic Assessment |
| :--- | :--- | :--- |
| **`From`** | `"Vanguard Treasury & Accounts" <accounts@vanguard-corp.com>` | Display-name and domain impersonation targeting Finance staff. |
| **`Reply-To`** | `"Settlement Desk" <settlement-verify@vanguard-billing-verify.tk>` | Redirects victim replies to an attacker-controlled `.tk` lookalike domain. |
| **`Return-Path`** | `<billing-notice@mail-relay-alerts.xyz>` | Envelope sender does not align with the visible `From` domain. |
| **`Received` (Origin)** | `185.220.101.1` (`srv-outbound04.mail-relay-alerts.xyz`) | True originating external relay IP extracted from bottom-most external hop. |
| **`Authentication-Results`** | `SPF=FAIL`, `DKIM=FAIL`, `DMARC=FAIL (p=REJECT)` | Complete failure of sender authorization, message integrity, and domain alignment. |

---

## 3. Extracted Indicators of Compromise (IOCs) & Threat Intel Verdicts

| IOC Type | Indicator Value | Threat Intelligence Verdict |
| :--- | :--- | :--- |
| **Originating IP** | `185.220.101.1` | **AbuseIPDB:** `100/100` Confidence (`DE`, ISP: `Artikel10 e.V.`) \| **VirusTotal:** `13 malicious / 4 suspicious` |
| **Phishing URL** | `http://vanguard-billing-verify.tk` | Unencrypted HTTP credential-harvesting lookalike domain (`MITRE T1566.002`). |
| **Attachment Name** | `Invoice_INV9042.pdf.exe` | Masqueraded double-extension Windows executable (`MITRE T1036.007` / `T1566.001`). |
| **Attachment SHA-256** | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | **VirusTotal:** `66 malicious / 0 suspicious` vendor detections. |

---

## 4. SOAR Enrichment & Containment Actions
1. **Automated Header Parsing & IOC Enrichment (`phishing_triage.py`):** Dissected `.eml` MIME parts, computed attachment SHA-256 hash, enriched all IOCs via AbuseIPDB and VirusTotal APIs, and created Jira ticket **`KAN-8`**.
2. **Analyst Containment Gate (`QUARANTINED_AND_IOCS_BLOCKED`):**
   * Quarantined and purged the phishing message from **`finance@vanguard.local`**.
   * Blocked originating relay IP **`185.220.101.1`** and domain **`vanguard-billing-verify.tk`** at the perimeter gateway/DNS sinkhole.
   * Added SHA-256 **`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`** to the endpoint EDR blocklist and archived the structured JSON audit trail (`sample-phishing-enrichment.json`).
3. **Preventive Mail Security Recommendations:**
   * Enforce strict **DMARC `p=reject`** enforcement on the inbound mail gateway (`mx1.vanguard.local`) so messages failing both SPF and DKIM are rejected before inbox delivery.
   * Configure attachment sandboxing and automatic quarantine rules for double-extension executables (`.pdf.exe`, `.doc.exe`, `.iso`, `.scr`).

---

## 5. Investigation Evidence & Artifacts

### A. Python Phishing Header Parser & Live Threat Intel Enrichment (`phishing_triage.py`)
![Python Phishing Triage & Live VT/AbuseIPDB Enrichment](../assets/screenshots/17a-case5-phishing-soar-terminal.png)

### B. Automated Jira Incident Ticket & Analyst Disposition (`KAN-8`)
![Jira Ticket KAN-8 Phishing IOC Summary](../assets/screenshots/17b-case5-jira-ticket-kan8.png)
![Jira Ticket KAN-8 Logged Analyst Containment Disposition](../assets/screenshots/17c-case5-jira-analyst-decision.png)
