# Vanguard SOC Operations — Complete Repeatable Build & Operations Manual

## Phase 1: GitHub Student Developer Pack & Cloud Codespace Provisioning
1. **GitHub Education Verification:** Apply at `https://github.com` using an academic email or valid student enrollment documentation to unlock GitHub Pro and increased monthly GitHub Codespaces compute/storage hours.
2. **Repository & Codespace Launch:** Create repository `vanguard-soc-operations`, launch a **4-core / 16 GB RAM** Ubuntu Codespace, and set the Codespace idle timeout to **240 minutes** in GitHub Settings -> Codespaces.

---

## Phase 2: Cloud Wazuh SIEM v4.9.2 Deployment & Disk Lock (Codespace)
1. **Configure OpenSearch Kernel Memory & Deploy Wazuh v4.9.2:**
   ```bash
   sudo sysctl -w vm.max_map_count=262144

# 2. Clone the official Wazuh Docker repository
git clone -b v4.9.2 https://github.com/wazuh/wazuh-docker.git

# 3. Enter the single-node deployment directory
cd wazuh-docker/single-node

# 4. Generate indexer certificates
docker compose -f generate-indexer-certs.yml run --rm generator

# 5. Start Wazuh
docker compose up -d
   ```
2. **Prevent 12 GB Offline CVE Feed Disk Exhaustion (Verified Permanent Lock):**
   ```bash
   sudo python3 -c '
   import re
   p = "/var/lib/docker/volumes/single-node_wazuh_etc/_data/ossec.conf"
   txt = open(p).read()
   txt = re.sub(r"(<vulnerability-detection>.*?<enabled>)yes(</enabled>.*?</vulnerability-detection>)", r"\g<1>no\g<2>", txt, flags=re.S)
   open(p, "w").write(txt)
   '
   sudo rm -rf /var/lib/docker/volumes/single-node_wazuh_queue/_data/vd /var/lib/docker/volumes/single-node_wazuh_queue/_data/vd_updater
   sudo touch /var/lib/docker/volumes/single-node_wazuh_queue/_data/vd /var/lib/docker/volumes/single-node_wazuh_queue/_data/vd_updater
   sudo chmod 000 /var/lib/docker/volumes/single-node_wazuh_queue/_data/vd /var/lib/docker/volumes/single-node_wazuh_queue/_data/vd_updater
   docker restart single-node-wazuh.manager-1
   ```
3. **Connect Cloud Tailscale Mesh (`100.93.207.40`):**
   ```bash
   curl -fsSL https://tailscale.com | sh
   sudo nohup tailscaled >/dev/null 2>&1 & sleep 2 && sudo tailscale up
   ```

---

## Phase 3: VirtualBox Segmented Lab & Inline Gateway (`suricata-gw-01`)
1. **Network Topology:**
   * `Kali-RedTeam`: `10.20.1.10/24` (`intnet-attacker`), static route `10.20.2.0/24 via 10.20.1.254`.
   * `suricata-gw-01`: `enp0s8` = `10.20.1.254/24`, `enp0s9` = `10.20.2.254/24`, kernel forwarding `sudo sysctl -w net.ipv4.ip_forward=1`.
   * `ubuntu-ssh-01`: `enp0s8` = `10.20.2.20/24` (`intnet-protected`), static route `10.20.1.0/24 via 10.20.2.254`.
2. **Install & Configure Suricata + Zeek (`suricata-gw-01`):**
   ```bash
   sudo sed -i 's|HOME_NET: "\[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\]"|HOME_NET: "[10.20.1.0/24,10.20.2.0/24]"|' /etc/suricata/suricata.yaml
   sudo suricata-update && sudo systemctl enable --now suricata
   sudo sed -i 's/interface=eth0/interface=enp0s8/' /opt/zeek/etc/node.cfg
   sudo /opt/zeek/bin/zeekctl deploy
   ```

---

## Phase 4: Wazuh Agent v4.9.2 Enrollment & Version Pinning (Both VMs)
1. **Install Exact Manager-Matched Agent (`4.9.2-1`) & Hold Version:**
   ```bash
   curl -fsSL https://wazuh.com | gpg --dearmor | sudo tee /usr/share/keyrings/wazuh.gpg > /dev/null
   echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://wazuh.com stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
   sudo apt-get update && sudo apt-get install -y --allow-downgrades wazuh-agent=4.9.2-1 && sudo apt-mark hold wazuh-agent
   ```
2. **Enroll with Cloud Manager (`100.93.207.40`), Strip Incompatible Tags & Start:**
   ```bash
   sudo rm -f /var/ossec/etc/client.keys && sudo /var/ossec/bin/agent-auth -m 100.93.207.40
   sudo sed -i 's/MANAGER_IP/100.93.207.40/g;/<users>/d;/<groups>/d;/<services>/d;/<browser_extensions>/d' /var/ossec/etc/ossec.conf
   sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent && sudo systemctl restart wazuh-agent
   ```
3. **Stream Suricata & Zeek Logs into Wazuh (`suricata-gw-01` only):**
   ```bash
   sudo sed -i 's|</ossec_config>|<localfile><log_format>json</log_format><location>/var/log/suricata/eve.json</location></localfile><localfile><log_format>syslog</log_format><location>/opt/zeek/logs/current/conn.log</location></localfile></ossec_config>|' /var/ossec/etc/ossec.conf && sudo systemctl restart wazuh-agent
   ```

---

## Phase 5: Python SOAR + Threat Intel + Jira Cloud Integration (Codespace)
1. **Install Dependencies & Store Credentials in `.env` (Excluded via `.gitignore`):**
   ```bash
   pip install -q requests python-dotenv
   ```
   Store `JIRA_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY=KAN`, `ABUSEIPDB_API_KEY`, and `VT_API_KEY` inside `.env`.
2. **Run Human-in-the-Loop Enrichment & Case Creation:**
   ```bash
   python3 03-python-soar-automation/alert_enricher.py
   ```

---

## Phase 6: Daily Codespace Wake-Up Routine (Whenever Codespace Sleeps)
```bash
sudo nohup tailscaled >/dev/null 2>&1 & sleep 2 && sudo tailscale up && cd /workspaces/vanguard-soc-operations && ./start-soc.sh
```

---

## Phase 7: Case 04 Repeatable Runbook — Suricata IDS-to-IPS (`NFQUEUE` Inline Prevention)

### 1. Start Target Web Application (`ubuntu-ssh-01` — `10.20.2.20`)
* Clear any previous host containment rules and launch an HTTP server on TCP port `8080`:
  ```bash
  sudo iptables -F INPUT
  nohup python3 -m http.server 8080 >/dev/null 2>&1 &
  ss -tlnp | grep 8080
  ```

### 2. Configure Custom Suricata Signature & VirtualBox Tuning (`suricata-gw-01`)
1. **Point Suricata packet capture (`af-packet`) to `enp0s8` and disable VirtualBox NIC checksum drops:**
   ```bash
   sudo sed -i 's/interface: eth0/interface: enp0s8/' /etc/suricata/suricata.yaml
   sudo sed -i 's/checksum-checks: auto/checksum-checks: no/' /etc/suricata/suricata.yaml
   ```
2. **Add Custom Directory Traversal Signature (`SID 9000001`) directly to `/var/lib/suricata/rules/suricata.rules`:**
   ```bash
   echo 'alert tcp 10.20.1.0/24 any -> 10.20.2.0/24 8080 (msg:"VANGUARD-IDS HTTP Directory Traversal Exploit Attempt"; flow:established,to_server; content:"../"; sid:9000001; rev:1;)' | sudo tee -a /var/lib/suricata/rules/suricata.rules
   sudo systemctl restart suricata
   ```

### 3. Configure Custom Wazuh Correlation Rule (`Rule 100101` — Cloud Codespace)
* Escalate any `VANGUARD-IDS` Suricata alert to **Severity Level 11** (`MITRE T1190`):
  ```bash
  docker exec single-node-wazuh.manager-1 bash -c 'printf "<group name=\"local,suricata,ids,\">\n  <rule id=\"100101\" level=\"11\">\n    <if_sid>86601</if_sid>\n    <match>VANGUARD-IDS</match>\n    <description>Inline Suricata NIDS High-Confidence Web Exploit / Intrusion</description>\n    <mitre><id>T1190</id></mitre>\n  </rule>\n</group>\n" > /var/ossec/etc/rules/local_rules.xml'
  docker restart single-node-wazuh.manager-1
  ```

### 4. Execute Phase 1 (Passive IDS Mode) & Trigger Python SOAR + Jira (`KAN-5`)
1. **Fire unnormalized HTTP path-traversal payload from `Kali-RedTeam` (`10.20.1.10`):**
   ```bash
   IP="10.20.2.20" && P="8080" && PAY="../../../../etc/passwd" && curl -v --path-as-is "http://\$IP:P/PAY"
   ```
2. **Verify passive IDS detection (`"action": "allowed"`) on `suricata-gw-01`:**
   ```bash
   sudo grep "VANGUARD-IDS" /var/log/suricata/eve.json | tail -n 2
   ```
3. **Run Human-in-the-Loop Python SOAR (`Codespace`) and approve containment (`1`):**
   ```bash
   python3 03-python-soar-automation/alert_enricher.py
   ```

### 5. Escalate to Phase 2 (`NFQUEUE` Inline IPS Prevention — `suricata-gw-01`)
1. **Change `SID 9000001` from `alert` to `drop`:**
   ```bash
   sudo sed -i '/9000001/s/alert/drop/' /var/lib/suricata/rules/suricata.rules
   ```
2. **Hook kernel `FORWARD` traffic into `NFQUEUE` Queue `0` and start Suricata IPS daemon (`-q 0 -D`):**
   ```bash
   sudo iptables -I FORWARD -j NFQUEUE --queue-num 0
   sudo systemctl stop suricata
   sudo killall -9 suricata 2>/dev/null; sudo rm -f /var/run/suricata.pid
   sudo suricata -c /etc/suricata/suricata.yaml -q 0 -D
   ```
3. **Verify Inline IPS Mid-Flight Drop from `Kali-RedTeam` & `eve.json`:**
   * Re-run `curl -v --path-as-is "http://$IP:$P/$PAY"` from Kali -> connection hangs after TCP handshake (`Request completely sent off`) as `suricata-gw-01` drops the malicious packet mid-flight.
   * Verify `"action": "blocked"` in `/var/log/suricata/eve.json`:
     ```bash
     sudo grep "9000001" /var/log/suricata/eve.json | tail -n 1
     ```

### 6. Post-Test Cleanup (Restore Normal Routing & Passive IDS — `suricata-gw-01`)
```bash
sudo iptables -D FORWARD -j NFQUEUE --queue-num 0
sudo killall -9 suricata 2>/dev/null; sudo rm -f /var/run/suricata.pid
sudo systemctl start suricata
```

---

## Phase 8: Case 03 Repeatable Runbook — Zeek Network Security Monitoring (NSM) & DNS/HTTP Threat Hunting

### 1. Enable Structured JSON Output in Zeek (`suricata-gw-01`)
1. **Load Zeek's built-in JSON logging policy and redeploy the sensor:**
   ```bash
   echo '@load policy/tuning/json-logs.zeek' | sudo tee -a /opt/zeek/share/zeek/site/local.zeek
   sudo /opt/zeek/bin/zeekctl check
   sudo /opt/zeek/bin/zeekctl deploy
   ```
2. **Verify JSON serialization in `/opt/zeek/logs/current/conn.log`:**
   ```bash
   sudo tail -n 2 /opt/zeek/logs/current/conn.log
   ```

### 2. Stream 5 Zeek Protocol Logs into Wazuh Agent (`suricata-gw-01`)
1. **Configure `<localfile>` JSON collectors in `/var/ossec/etc/ossec.conf` for `conn.log`, `dns.log`, `http.log`, `ssl.log`, and `weird.log`:**
   ```xml
   <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/conn.log</location></localfile>
   <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/dns.log</location></localfile>
   <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/http.log</location></localfile>
   <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/ssl.log</location></localfile>
   <localfile><log_format>json</log_format><location>/opt/zeek/logs/current/weird.log</location></localfile>
   ```
2. **Restart Wazuh agent and verify active status:**
   ```bash
   sudo systemctl restart wazuh-agent
   sudo systemctl status wazuh-agent --no-pager | head -n 5
   ```

### 3. Deploy Custom Wazuh Zeek Correlation Rules (`Rules 100200–100203` — Cloud Codespace)
1. **Append custom Zeek detection rules (`T1595.002` Scanner User-Agent, `T1071.004` DNS Tunneling, `T1205` Weird Protocol Anomalies) to `02-detection-rules/wazuh-custom-rules/local_rules.xml`, copy into `single-node-wazuh.manager-1`, and restart:**
   ```bash
   docker cp 02-detection-rules/wazuh-custom-rules/local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
   docker restart single-node-wazuh.manager-1
   ```

### 4. Execute Red-Team NSM Simulations (`Kali-RedTeam` -> `10.20.2.20`)
1. **Ensure target HTTP server (`ubuntu-ssh-01`) and gateway routing (`suricata-gw-01`) are active:**
   * On `ubuntu-ssh-01`: `sudo iptables -F INPUT && sudo ip route replace 10.20.1.0/24 via 10.20.2.254 && nohup python3 -m http.server 8080 >/dev/null 2>&1 &`
   * On `suricata-gw-01`: `sudo sysctl -w net.ipv4.ip_forward=1 && sudo iptables -F FORWARD`
2. **Trigger Scanner (`Rule 100201`), DNS Tunneling (`Rule 100202`), and Malformed HTTP (`Rule 100203`) from `Kali-RedTeam` (`10.20.1.10`):**
   ```bash
   sudo ip route replace 10.20.2.0/24 via 10.20.1.254
   curl -I -A "Nikto/2.1.6" "http://10.20.2"
   dig @10.20.2.20 a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5.vanguard.local +tries=1 +time=1
   printf "GET / HTTP\(/1.1\r\nHost:\) 10.20.2.20\(\r\nBad Header Without Colon\r\n\r\\)n" | nc -w 2 10.20.2.20 8080
   ```

### 5. Verify Wazuh Alerts & Trigger Human-in-the-Loop Python SOAR + Jira (`KAN-6`)
1. **Confirm custom Zeek alerts (`100201`–`100203`) in Wazuh `alerts.json` (`Codespace`):**
   ```bash
   docker exec single-node-wazuh.manager-1 grep -E '"id":"10020[1-3]"' /var/ossec/logs/alerts/alerts.json | tail -n 5
   ```
2. **Execute Python SOAR enrichment (`03-python-soar-automation/alert_enricher.py`) and approve containment (`1`):**
   ```bash
   python3 03-python-soar-automation/alert_enricher.py
   ```

   ---

---

## Phase 9: Windows Active Directory (`vanguard.local`) & Sysmon Endpoint Telemetry

### 1. Promote Windows Server 2022 Domain Controller (`WIN-5TMNTBQP9GI` — `10.20.2.10/24`)
1. **Assign Static IPv4 & Promote to Active Directory Forest (`vanguard.local`):**
   ```powershell
   New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.20.2.10 -PrefixLength 24 -DefaultGateway 10.20.2.254
   Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
   Install-ADDSForest -DomainName vanguard.local -InstallDns -Force
   ```

### 2. Join Windows 10 Enterprise Workstation (`win10-ws-01` — `10.20.2.30/24`)
1. **Configure Static IP, Point DNS to AD DC & Join `vanguard.local`:**
   ```powershell
   New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.20.2.30 -PrefixLength 24 -DefaultGateway 10.20.2.254
   Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 10.20.2.10
   Add-Computer -DomainName vanguard.local -Credential VANGUARD\Administrator -NewName win10-ws-01 -Restart -Force
   ```

### 3. Deploy Sysmon v15.31 & Wazuh Agent `v4.9.2-1` (Both Windows Endpoints)
1. **Install Sysmon (`SwiftOnSecurity` XML), Enroll Wazuh Agent (`100.93.207.40`) & Collect `Sysmon/Operational`:**
   ```powershell
   C:\Sysmon\Sysmon64.exe -accepteula -i C:\sysmonconfig-export.xml
   Start-Process msiexec.exe -ArgumentList '/i C:\wazuh-agent-4.9.2-1.msi /q WAZUH_MANAGER="100.93.207.40"' -Wait
   $c = "C:\Program Files (x86)\ossec-agent\ossec.conf"
   (Get-Content $c) -replace '</ossec_config>', "<localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>`n</ossec_config>" | Set-Content \$c
   Restart-Service WazuhSvc; Get-Service Sysmon64, WazuhSvc
   ```

### 4. Enable Hybrid Tailscale NAT Routing (`suricata-gw-01`)
1. **Forward `10.20.2.0/24` Endpoint Telemetry Over `tailscale0`:**
   ```bash
   sudo sysctl -w net.ipv4.ip_forward=1
   sudo iptables -t nat -A POSTROUTING -s 10.20.2.0/24 -o tailscale0 -j MASQUERADE
   ```
### 5. Deploy Custom Wazuh Sysmon Detection Rules & Enable SOAR Ingestion (Codespace)
1. **Append Custom Sysmon Rules (`100301` Encoded PowerShell & `100302` AD Domain Recon) to `02-detection-rules/wazuh-custom-rules/local_rules.xml` and Deploy:**
   ```xml
   <group name="local,sysmon,windows,">
     <rule id="100301" level="11">
       <if_group>sysmon_event1</if_group>
       <field name="win.eventdata.commandLine" type="pcre2">(?i)(powershell|pwsh).*(-enc|-encodedcommand)</field>
       <description>Sysmon: Obfuscated / Base64-Encoded PowerShell Execution Detected on \$(win.system.computer)</description>
       <mitre><id>T1059.001</id></mitre>
     </rule>

     <rule id="100302" level="10">
       <if_group>sysmon_event1</if_group>
       <field name="win.eventdata.commandLine" type="pcre2">(?i)(domain admins|enterprise admins|nltest\s+/dclist)</field>
       <description>Sysmon: Active Directory Privileged Group &amp; Domain Controller Reconnaissance on \$(win.system.computer)</description>
       <mitre><id>T1087.002</id></mitre>
     </rule>
   </group>
   ```
   ```bash
   sed -i 's/"zeek" in groups/"zeek" in groups or "sysmon" in groups/' /workspaces/vanguard-soc-operations/03-python-soar-automation/alert_enricher.py
   docker cp /workspaces/vanguard-soc-operations/02-detection-rules/wazuh-custom-rules/local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
   docker restart single-node-wazuh.manager-1
   ```

### 6. Execute Case 02 Adversary Emulation & Trigger Python SOAR (`KAN-7`)
1. **Run Benign PowerShell & Active Directory Discovery Commands on `win10-ws-01` (`10.20.2.30`):**
   ```powershell
   powershell.exe -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMAaQBtAHUAbABhAHQAZQBkACAAQwAyACAAUABhAHkAbABvAGEAZAAgAEUAeABlAGMAdQB0AGkAbwBuACAAbwBuACAAdwBpAG4AMQAwAC0AdwBzAC0AMAAxACIA
   net group "Domain Admins" /domain; nltest /dclist:vanguard.local
   ```
2. **Verify Sysmon Alerts (`Rule 100302`) in Wazuh and Run SOAR Triage in Codespace:**
   ```bash
   docker exec single-node-wazuh.manager-1 grep -E "100301|100302" /var/ossec/logs/alerts/alerts.json | tail -n 2
   python3 /workspaces/vanguard-soc-operations/03-python-soar-automation/alert_enricher.py
   ```

---

## Phase 10: Spear-Phishing Header Forensics & IOC Enrichment (Case 05)

### 1. Prepare Spear-Phishing `.eml` Sample & Python Triage Engine (`Codespace`)
1. **Verify Sample Email & Parser Script Exist in `03-python-soar-automation/`:**
   * Sample artifact: `03-python-soar-automation/samples/urgent_wire_invoice.eml` (forged `From` vs. `Reply-To`, failing `SPF`/`DKIM`/`DMARC`, malicious URL `http://vanguard-billing-verify.tk`, and EICAR test attachment `Invoice_INV9042.pdf.exe`).
   * Triage & enrichment script: `03-python-soar-automation/phishing_triage.py`.

### 2. Execute Email Header Analysis, Threat Intel Enrichment & Jira Escalation (`KAN-8`)
1. **Run `phishing_triage.py` to Dissect Headers, Query AbuseIPDB & VirusTotal v3, and Provision Jira Ticket:**
   ```bash
   cd /workspaces/vanguard-soc-operations
   python3 03-python-soar-automation/phishing_triage.py
   ```
2. **Approve Analyst Containment Gate (`[1]`):**
   * Select `[1] Quarantine Email, Block Relay IP/Domain & Purge Mailbox` to log `QUARANTINED_AND_IOCS_BLOCKED` on Jira ticket `KAN-8` and archive `03-python-soar-automation/sample-phishing-enrichment.json`.
