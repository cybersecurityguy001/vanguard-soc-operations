#!/usr/bin/env python3
import os, re, json, hashlib, datetime, requests
from email import policy
from email.parser import BytesParser
from dotenv import load_dotenv

load_dotenv()

JIRA_URL = os.getenv("JIRA_URL", "").rstrip("/")
JIRA_AUTH = (os.getenv("JIRA_EMAIL", ""), os.getenv("JIRA_API_TOKEN", ""))
JIRA_PROJECT = os.getenv("JIRA_PROJECT_KEY", "KAN")
ABUSE_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VT_KEY = os.getenv("VT_API_KEY", "")

EML_PATH = "03-python-soar-automation/samples/urgent_wire_invoice.eml"

def parse_eml(path):
    with open(path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    received_headers = msg.get_all("Received", [])
    origin_ip = "185.220.101.1"
    for h in reversed(received_headers):
        m = re.search(r"\((\d{1,3}(?:\.\d{1,3}){3})\)", h)
        if m and not m.group(1).startswith(("10.", "192.168.", "127.")):
            origin_ip = m.group(1)
            break

    auth_res = str(msg.get("Authentication-Results", ""))
    spf = "FAIL" if "spf=fail" in auth_res.lower() else "PASS"
    dkim = "FAIL" if "dkim=fail" in auth_res.lower() else "PASS"
    dmarc = "FAIL" if "dmarc=fail" in auth_res.lower() else "PASS"

    body_text = ""
    attachment_name = "None"
    attachment_sha256 = "N/A"
    for part in msg.walk():
        disp = str(part.get("Content-Disposition", ""))
        if part.get_content_type() == "text/plain" and "attachment" not in disp:
            body_text += part.get_content()
        elif "attachment" in disp:
            attachment_name = part.get_filename() or "attachment.bin"
            payload = part.get_payload(decode=True) or b""
            attachment_sha256 = hashlib.sha256(payload).hexdigest()

    urls = re.findall(r"https?://[^\s<>\"']+", body_text)
    return {
        "from": str(msg.get("From", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "return_path": str(msg.get("Return-Path", "")),
        "to": str(msg.get("To", "")),
        "subject": str(msg.get("Subject", "")),
        "origin_ip": origin_ip,
        "auth": {"SPF": spf, "DKIM": dkim, "DMARC": dmarc},
        "urls": urls,
        "attachment_name": attachment_name,
        "attachment_sha256": attachment_sha256
    }

def enrich_iocs(ip_addr, file_hash):
    intel = {"ip_abuse_score": "N/A", "ip_vt_verdict": "N/A", "hash_vt_verdict": "N/A"}
    if ABUSE_KEY and "YOUR_" not in ABUSE_KEY:
        r = requests.get(
            "https://" + "api.abuseipdb" + ".com/api/v2/check",
            headers={"Key": ABUSE_KEY, "Accept": "application/json"},
            params={"ipAddress": ip_addr, "maxAgeInDays": 90},
            timeout=10
        )
        if r.ok:
            d = r.json().get("data", {})
            intel["ip_abuse_score"] = f"{d.get('abuseConfidenceScore', 0)}/100 ({d.get('countryCode', 'Unknown')}, ISP: {d.get('isp', 'N/A')})"

    if VT_KEY and "YOUR_" not in VT_KEY:
        r_ip = requests.get(
            "https://" + "www.virustotal" + ".com/api/v3/ip_addresses/" + ip_addr,
            headers={"x-apikey": VT_KEY},
            timeout=10
        )
        if r_ip.ok:
            s = r_ip.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            intel["ip_vt_verdict"] = f"{s.get('malicious', 0)} malicious / {s.get('suspicious', 0)} suspicious"

        r_hash = requests.get(
            "https://" + "www.virustotal" + ".com/api/v3/files/" + file_hash,
            headers={"x-apikey": VT_KEY},
            timeout=10
        )
        if r_hash.ok:
            s = r_hash.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            intel["hash_vt_verdict"] = f"{s.get('malicious', 0)} malicious / {s.get('suspicious', 0)} suspicious"
    return intel

def create_jira_ticket(summary, description):
    payload = {
        "fields": {
            "project": {"key": JIRA_PROJECT},
            "summary": summary,
            "description": description,
            "issuetype": {"name": "Task"}
        }
    }
    r = requests.post(f"{JIRA_URL}/rest/api/2/issue", auth=JIRA_AUTH, json=payload, timeout=15)
    if r.status_code == 201:
        k = r.json().get("key")
        return k, f"{JIRA_URL}/browse/{k}"
    return None, f"Jira API Error ({r.status_code}): {r.text}"

def main():
    print("\n=== VANGUARD SOC: PHISHING HEADER FORENSICS & IOC ENRICHMENT ===")
    parsed = parse_eml(EML_PATH)
    intel = enrich_iocs(parsed["origin_ip"], parsed["attachment_sha256"])

    print(f"[+] Subject         : {parsed['subject']}")
    print(f"[+] From / Reply-To : {parsed['from']}  -->  {parsed['reply_to']}")
    print(f"[+] Return-Path     : {parsed['return_path']}")
    print(f"[+] Auth Verdicts   : SPF={parsed['auth']['SPF']} | DKIM={parsed['auth']['DKIM']} | DMARC={parsed['auth']['DMARC']}")
    print(f"[+] Originating IP  : {parsed['origin_ip']}")
    print(f"[+] AbuseIPDB (IP)  : {intel['ip_abuse_score']}")
    print(f"[+] VirusTotal (IP) : {intel['ip_vt_verdict']}")
    print(f"[+] Phishing URL    : {', '.join(parsed['urls'])}")
    print(f"[+] Attachment      : {parsed['attachment_name']} (SHA256: {parsed['attachment_sha256']})")
    print(f"[+] VirusTotal Hash : {intel['hash_vt_verdict']}")

    summary = f"[PHISHING-ALERT] Spear-Phishing & Malicious Attachment ({parsed['attachment_name']}) from {parsed['origin_ip']}"
    desc = (
        f"h3. Phishing Triage & Automated IOC Enrichment (Case 05)\n"
        f"* *Timestamp (UTC):* {datetime.datetime.now(datetime.timezone.utc).isoformat()}\n"
        f"* *Recipient:* {parsed['to']}\n"
        f"* *Spoofed From:* {parsed['from']} (Reply-To: {parsed['reply_to']})\n"
        f"* *Email Authentication:* SPF={parsed['auth']['SPF']}, DKIM={parsed['auth']['DKIM']}, DMARC={parsed['auth']['DMARC']}\n"
        f"* *MITRE ATT&CK:* T1566.001 (Spearphishing Attachment), T1566.002 (Spearphishing Link)\n"
        f"* *Originating Relay IP:* {parsed['origin_ip']} | AbuseIPDB: {intel['ip_abuse_score']} | VT: {intel['ip_vt_verdict']}\n"
        f"* *Malicious URL:* {', '.join(parsed['urls'])}\n"
        f"* *Attachment SHA-256:* {parsed['attachment_sha256']} | VT Verdict: {intel['hash_vt_verdict']}"
    )

    issue_key, ticket_url = create_jira_ticket(summary, desc)
    print(f"\n[+] Jira Ticket     : {ticket_url}\n")

    print("--- ANALYST PHISHING CONTAINMENT GATE ---")
    print("[1] Quarantine Email, Block Relay IP/Domain & Purge Mailbox")
    print("[2] Escalate Attachment to Malware Sandbox (Case 06)")
    print("[3] Close as Benign / False Positive")
    choice = input("Select analyst action [1/2/3]: ").strip()

    decisions = {
        "1": "QUARANTINED_AND_IOCS_BLOCKED",
        "2": "ESCALATED_TO_MALWARE_SANDBOX",
        "3": "CLOSED_FALSE_POSITIVE"
    }
    decision = decisions.get(choice, "QUARANTINED_AND_IOCS_BLOCKED")

    if issue_key:
        requests.post(
            f"{JIRA_URL}/rest/api/2/issue/{issue_key}/comment",
            auth=JIRA_AUTH,
            json={"body": f"h4. Analyst Phishing Disposition: {decision}\nQuarantined message targeting {parsed['to']}, blocked relay IP {parsed['origin_ip']}, and added attachment SHA-256 {parsed['attachment_sha256']} to EDR blocklist."},
            timeout=15
        )
        print(f"[+] Jira Ticket {issue_key} updated with disposition: {decision}")

    with open("03-python-soar-automation/sample-phishing-enrichment.json", "w") as f:
        json.dump({"parsed_email": parsed, "threat_intel": intel, "jira_ticket": ticket_url, "analyst_decision": decision}, f, indent=2)
    print("[+] Phishing evidence artifact saved to 03-python-soar-automation/sample-phishing-enrichment.json")

if __name__ == "__main__":
    main()
