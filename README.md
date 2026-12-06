# home-soc-lab

> **Work in progress.** Last updated December 2026.

A home SOC lab with Wazuh SIEM, Sysmon telemetry and (next) Atomic Red Team attack simulation.

## Stack

Two VMs in VirtualBox on my Windows laptop.

| VM | OS | Role | RAM |
|---|---|---|---|
| wazuh-server | Ubuntu Server 24.04.5 | Wazuh 4.14.11 all-in-one (manager, indexer, dashboard), static IP 10.0.2.10 | 6 GB |
| win11-endpoint | Windows 11 Enterprise (evaluation) | Monitored endpoint: Sysmon ([SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config)), Wazuh agent 4.14.11, PowerShell Script Block + Module logging | 4 GB |

## Architecture

```
win11-endpoint (Sysmon + PowerShell logs)
  -> Wazuh agent
  -> 1514/tcp -> Wazuh manager on wazuh-server (decodes logs, applies rules)
  -> Wazuh indexer (stores alerts)
  -> Wazuh dashboard (my laptop: 127.0.0.1:8443 -> 10.0.2.10:443)
```

Both VMs sit on a VirtualBox NAT Network called "SOCLab" (10.0.2.0/24). The dashboard is reached through a port forward on the host.

Diagram coming.

## Detections

| Rule ID | Technique | What it catches | Status |
|---|---|---|---|
| 100101 | T1033 System Owner/User Discovery | whoami.exe process creation (Sysmon Event ID 1) | Tested 2026-12-06 |

## Evidence

- [01-wazuh-agent-active.png](screenshots/01-wazuh-agent-active.png): the agent `win11-endpoint` (10.0.2.3) showing as Active in the Wazuh dashboard.
- [02-rule-100101-whoami-alert.png](screenshots/02-rule-100101-whoami-alert.png): the rule 100101 alert opened in Wazuh, showing the image (whoami.exe), the parent process (powershell.exe), file hashes and integrity level High.
- [04-sysmon-event-viewer.png](screenshots/04-sysmon-event-viewer.png): the same whoami event as Sysmon Event ID 1 in Event Viewer on the endpoint.

Screenshots 02 and 04 show the same event from both ends: 04 is the raw log on the endpoint, 02 is that log after it reached the SIEM and matched my rule.
Matched on ProcessId 7452 and ProcessGuid. The Wazuh timestamp is the server's clock, which is about 9 s behind the endpoint's (NTP fix on my to-do list).

More screenshots (search results, alert list, running services, VM snapshots) are in [screenshots/](screenshots/).

## Configs

- [configs/local_rules.xml](configs/local_rules.xml): goes on the Wazuh server at `/var/ossec/etc/rules/local_rules.xml` (custom rule 100101).
- [configs/ossec-agent-localfile.xml](configs/ossec-agent-localfile.xml): added to the end of `C:\Program Files (x86)\ossec-agent\ossec.conf` on the endpoint so the agent also reads the Sysmon and PowerShell logs.
- [configs/powershell-logging.ps1](configs/powershell-logging.ps1): run once in an admin PowerShell on the endpoint to turn on Script Block Logging (4104) and Module Logging (4103).

## Problems I hit

- **whoami never showed up in Wazuh.** By default, Wazuh only stores events that match a rule of level 3 or higher. A plain Sysmon Event 1 only matches a level-0 base rule, so it was dropped. I wrote rule 100101 (level 5) to catch whoami.exe.
- **Endpoint clock was 30 minutes ahead.** The Windows VM was on Sydney time and I'm in Adelaide. I fixed it with `Set-TimeZone -Id "Cen. Australia Standard Time"` so the timelines on the endpoint and in Wazuh match.
- **The VMs couldn't see each other.** Plain VirtualBox NAT gives each VM its own isolated network. I switched both to a NAT Network.
- **Wazuh install hung.** I was installing Windows in the other VM at the same time and probably ran out of RAM (I didn't confirm it). I reran the install with only the server running.
- **Rule 92219 ("Possible DLL search order hijack") fires on Windows Update files.** These are false positives from files under `C:\Windows\SoftwareDistribution\Download\`. Tuning is planned, not done yet.

## Next steps

- [ ] Run Atomic Red Team T1136.001 (create local account) and T1053.005 (scheduled task)
- [ ] Write rule 100100 for scheduled task creation
- [ ] Tune rule 92219 for Windows Update false positives
- [ ] Fix the ~9 s clock difference between wazuh-server and win11-endpoint (NTP)
- [ ] Draw the architecture diagram
