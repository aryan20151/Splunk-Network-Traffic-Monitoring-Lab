# Network Traffic Monitoring & C2 Threat Detection Lab (Splunk SIEM)

![Splunk](https://img.shields.io/badge/SIEM-Splunk%20Enterprise-black?logo=splunk)
![OS](https://img.shields.io/badge/Endpoint-Windows%2011-blue?logo=windows)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1071%20%7C%20T1571-red)
![Role](https://img.shields.io/badge/Focus-SOC%20Tier%201%20Network%20Triage-green)

## Project Overview
This project simulates a **SOC Tier 1 Network Monitoring & Threat Hunting** workflow using **Splunk Enterprise** on a Windows 11 endpoint (`DESKTOP-EFI25E3`). Native Windows network telemetry (TCP connections, UDP endpoints, DNS client cache, and DHCP/IP configuration) is collected, parsed into structured fields using SPL regular expressions, baselined, and analyzed to detect simulated Command & Control (C2) outbound connections and malicious domain lookups.

## Lab Architecture & Environment
* **SIEM Platform:** Splunk Enterprise (`index=main`)
* **Monitored Host:** Windows 11 Workstation (`192.168.1.9`)
* **Log Collection Directory:** `C:\NetworkLab\`
* **Telemetry Sources:**
  * `tcp.log` — Active TCP connections & states (`Get-NetTCPConnection`)
  * `udp.log` — Open UDP ports & local bindings (`Get-NetUDPEndpoint`)
  * `dns.log` / `dns_live.log` — Local DNS resolver cache (`Get-DnsClientCache`)
  * `dhcp.log` — Network adapter & IP baseline (`ipconfig /all`)

## MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Detection Logic |
| :--- | :--- | :--- | :--- |
| **Command and Control** | `T1571` | Non-Standard Port | Outbound TCP `Established` connection on C2 port `4444` (`185.220.101.5`) |
| **Command and Control** | `T1071.004` | Application Layer Protocol: DNS | DNS queries resolving suspicious high-risk TLDs (`.ru`, `.xyz`, `.tk`, `.top`) |

## Step-by-Step Implementation

### 1. Network Telemetry Collection (PowerShell)
Baseline network logs were generated and monitored continuously via Splunk's file monitor input (`C:\NetworkLab\`):
```powershell
New-Item -Path "C:\NetworkLab" -ItemType Directory -Force
Get-NetTCPConnection | Out-File C:\NetworkLab\tcp.log
Get-NetUDPEndpoint | Out-File C:\NetworkLab\udp.log
Get-DnsClientCache | Out-File C:\NetworkLab\dns.log
ipconfig /all | Out-File C:\NetworkLab\dhcp.log
```

### 2. Attack Simulation (IoC Injection)
To validate detection rules against realistic attacker behavior, C2 beaconing and malicious DNS resolution events were injected into the monitored logs:
```powershell
"192.168.1.9      54321   185.220.101.5   4444   Established   12   9999" | Out-File -FilePath C:\NetworkLab\tcp.log -Append
"update-win-security.ru   update-win-security.ru   A   Success   Answer   60   4   185.220.101.5" | Out-File -FilePath C:\NetworkLab\dns.log -Append
"c2-payload-drop.xyz   c2-payload-drop.xyz   A   Success   Answer   60   4   45.33.32.156" | Out-File -FilePath C:\NetworkLab\dns_live.log -Encoding ascii
```

### 3. SPL Threat Hunting & Multi-Source Correlation Query
Saved in `spl_queries/01_c2_and_dns_threat_hunt.spl` — parses multi-line unstructured Windows command outputs using `makemv`, `mvexpand`, and `rex`, correlating suspicious outbound ports with high-risk DNS resolutions:
```spl
index=main (source="*tcp.log" OR source="*dns*.log")
| makemv delim="
" _raw
| mvexpand _raw
| rex field=_raw "^(?<LocalAddress>\S+)\s+(?<LocalPort>\d+)\s+(?<RemoteAddress>\S+)\s+(?<RemotePort>\d+)\s+(?<State>\S+)"
| rex field=_raw "^(?<Domain>\S+)\s+\S+\s+(?<RecordType>A|AAAA|CNAME)\s+\S+\s+\S+\s+\d+\s+\d+\s+(?<Resolved_IP>\S+)"
| where (RemotePort=4444 OR RemotePort=1337 OR RemotePort=5555 OR RemoteAddress="185.220.101.5") OR (match(Domain, "\.(ru|tk|xyz|top)$") OR Resolved_IP="185.220.101.5")
| eval Threat_Type=if(isnotnull(RemotePort), "Suspicious C2 Outbound Port (" . RemotePort . ")", "Malicious C2 Domain Lookup (" . Domain . ")")
| eval Indicator=coalesce(RemoteAddress, Domain)
| table _time, source, Threat_Type, Indicator, State, Resolved_IP
```

### 4. TCP State Distribution Query
Saved in `spl_queries/02_tcp_connection_states.spl` — aggregates socket states for dashboard visualization:
```spl
index=main source="*tcp.log"
| rex max_match=0 "(?<State>Listen|Established|TimeWait|Bound)"
| mvexpand State
| stats count by State
```

## Automated Alerting Configuration
* **Alert Name:** `Suspicious C2 Connection & Malicious DNS Alert`
* **Alert Type:** Scheduled (`*/5 * * * *` — runs every 5 minutes)
* **Time Range:** Last 24 hours
* **Trigger Condition:** `Number of Results > 0`
* **Severity:** `High` (Added to Splunk Triggered Alerts)

## Screenshots
All execution screenshots are available inside the [`screenshots/`](Splunk-Network-Traffic-Monitoring-Lab/screenshots) directory:
* `01-baseline-network-analysis.png` — Baseline TCP network telemetry analysis
* `02-splunk-network-dashboard.png` — Splunk Dashboard Studio (Threat Table & TCP State Pie Chart)
* `03-alert-configuration.png` — Scheduled High-Severity alert rule configuration
* `04-triggered-alert-evidence.png` — Triggered alert evidence in Splunk

## Key SOC Analyst Takeaways
* **Log Parsing & Field Extraction:** Converted unstructured Windows CLI outputs into searchable key-value pairs using SPL regex (`rex`) and multi-value expansion (`mvexpand`).
* **Baseline vs. Anomaly:** Established normal local traffic baselines (`127.0.0.1` loopback, `Listen`/`Bound` ratios) to spot anomalous outbound C2 activity.
* **Cross-Log Correlation:** Linked DNS resolution (`update-win-security.ru` -> `185.220.101.5`) directly to an active outbound TCP socket on port `4444`.

## Author
**Aryan Pandita**  
* **GitHub:** [aryan20151](https://github.com/aryan20151)  
* **LinkedIn:** [aryan-pandita001](https://www.linkedin.com/in/aryan-pandita001)
