# home-soc-lab

> **Work in progress.** Last updated 7 December 2026.

A home SOC lab with Wazuh SIEM, Sysmon telemetry and Atomic Red Team attack simulation. I run real ATT&CK techniques on a Windows endpoint, check what the SIEM catches, and write custom rules for the gaps.

## Stack

Two VMs in VirtualBox on my Windows laptop.

| VM | OS | Role | RAM |
|---|---|---|---|
| wazuh-server | Ubuntu Server 24.04.5 | Wazuh 4.14.11 all-in-one (manager, indexer, dashboard), static IP 10.0.2.10 | 6 GB |
| win11-endpoint | Windows 11 Enterprise (evaluation) | Monitored endpoint: Sysmon ([SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config)), Wazuh agent 4.14.11, PowerShell Script Block + Module logging, [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam) for attack simulation | 4 GB |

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

Custom rules (in [configs/local_rules.xml](configs/local_rules.xml)):

| Rule ID | Level | Technique | What it catches | Status |
|---|---|---|---|---|
| 100100 | 10 | T1053.005 Scheduled Task | `schtasks.exe` with `/create` (Sysmon Event ID 1) | Tested 2026-12-07 with Atomic T1053.005 test 2 |
| 100101 | 5 | T1033 System Owner/User Discovery | whoami.exe process creation (Sysmon Event ID 1) | Tested 2026-12-06 |

Techniques the built-in Wazuh rules already caught:

| Technique | Atomic test | Built-in rules that fired |
|---|---|---|
| T1136.001 Create Local Account | Test 4, `net user /add` from cmd | 92040 net1.exe user creation (level 12), 60109 user account created/enabled (Security 4720/4722, level 8), plus group-change rules 60160/60170 |

## Walkthrough: scheduled task persistence (T1053.005)

Attackers create scheduled tasks so their code runs again after a reboot or logon. The AsyncRAT sample I analysed at uni did exactly this with `schtasks /create /sc ONLOGON /RL HIGHEST`.

1. **Baseline first.** I ran Atomic Red Team T1053.005 test 2 with no custom rule:
   `SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10`
   The only alert was built-in rule 92032, "Suspicious Windows cmd shell execution", at **level 3**, mapped to T1087/T1059.003. The event was in the SIEM, but nothing called it persistence, and a level 3 alert is easy to skim past. ([08a](screenshots/08a-t1053-baseline-rule-92032.png))
2. **The rule.** Rule 100100 matches Sysmon process creations where the image ends in `\schtasks.exe` **and** the command line contains `/create`, at level 10, tagged T1053.005. The alert text includes the user and the full command line, so an analyst sees what the task runs without opening it.
3. **Rerun.** 100100 fired on the same test, in place of 92032. `schtasks /delete` (the test cleanup) doesn't trigger it, because deleting a task isn't persistence. ([09a](screenshots/09a-rule-100100-fired-alert-list.png), [09](screenshots/09-rule-100100-schtasks-alert.png), [09b](screenshots/09b-rule-100100-process-fields.png))

**Triage when it fires:** check the parent process (an installer from Program Files is likely fine, `cmd`/`powershell`/`wscript`/Office is not), what `/TR` will run and from where (AppData, Temp and Users\Public are red flags), the trigger (`ONLOGON`/`ONSTART` survive reboots), the run level (`/RL HIGHEST`, `/RU SYSTEM`), and the user and integrity level.

**Expected false positives:** third-party installers and updaters that call `schtasks.exe`, and IT admin or deployment scripts. Windows Update and Defender also create tasks, but through the Task Scheduler API rather than `schtasks.exe`, so they don't trigger this rule.

**Known gap:** PowerShell's `Register-ScheduledTask`, WMI and direct API calls never start `schtasks.exe`, so this rule misses them. Windows Security Event 4698 ("a scheduled task was created") covers all of them, and is my next rule.

## Evidence

- [01-wazuh-agent-active.png](screenshots/01-wazuh-agent-active.png): the agent `win11-endpoint` (10.0.2.3) showing as Active in the Wazuh dashboard.
- [02-rule-100101-whoami-alert.png](screenshots/02-rule-100101-whoami-alert.png): the rule 100101 alert opened in Wazuh, showing the image (whoami.exe), the parent process (powershell.exe), file hashes and integrity level High.
- [04-sysmon-event-viewer.png](screenshots/04-sysmon-event-viewer.png): the same whoami event as Sysmon Event ID 1 in Event Viewer on the endpoint.

Screenshots 02 and 04 show the same event from both ends: 04 is the raw log on the endpoint, 02 is that log after it reached the SIEM and matched my rule.
Matched on ProcessId 7452 and ProcessGuid. The Wazuh timestamp is the server's clock, which is about 9 s behind the endpoint's (NTP fix on my to-do list).

- [07a-t1136-alert-chain.png](screenshots/07a-t1136-alert-chain.png): T1136.001 (`net user /add`) caught by built-in rules from two log sources: Sysmon (cmd -> net.exe -> net1.exe, rule 92040) and the Security log (events 4720/4722, rule 60109).

More screenshots (search results, alert list, running services, VM snapshots) are in [screenshots/](screenshots/).

## Configs

- [configs/local_rules.xml](configs/local_rules.xml): goes on the Wazuh server at `/var/ossec/etc/rules/local_rules.xml` (custom rules 100100 and 100101). Check it with `sudo /var/ossec/bin/wazuh-analysisd -t` before restarting `wazuh-manager`.
- [configs/ossec-agent-localfile.xml](configs/ossec-agent-localfile.xml): added to the end of `C:\Program Files (x86)\ossec-agent\ossec.conf` on the endpoint so the agent also reads the Sysmon and PowerShell logs.
- [configs/powershell-logging.ps1](configs/powershell-logging.ps1): run once in an admin PowerShell on the endpoint to turn on Script Block Logging (4104) and Module Logging (4103).

## Problems I hit

- **whoami never showed up in Wazuh.** By default, Wazuh only stores events that match a rule of level 3 or higher. A plain Sysmon Event 1 only matches a level-0 base rule, so it was dropped. I wrote rule 100101 (level 5) to catch whoami.exe.
- **Endpoint clock was 30 minutes ahead.** The Windows VM was on Sydney time and I'm in Adelaide. I fixed it with `Set-TimeZone -Id "Cen. Australia Standard Time"` so the timelines on the endpoint and in Wazuh match.
- **The VMs couldn't see each other.** Plain VirtualBox NAT gives each VM its own isolated network. I switched both to a NAT Network.
- **Wazuh install hung.** I was installing Windows in the other VM at the same time and probably ran out of RAM (I didn't confirm it). I reran the install with only the server running.
- **The Wazuh dashboard and SSH stopped responding after the lab sat idle for about 2 hours.** SSH accepted my password and then hung. I checked for memory problems after a reset: no out-of-memory kills in the previous boot's kernel log, the indexer heap is capped at 1 GB, and 3.4 GB was free. Most likely my laptop slept and the VM froze. Now I shut the VMs down when I step away.
- **Invoke-AtomicTest stopped working after a reboot** ("running scripts is disabled"). `Set-ExecutionPolicy Bypass -Scope Process` only lasts for one PowerShell window, so I run it and the `Import-Module` line at the start of each session. I kept it per-window on purpose instead of turning script protection off for the whole machine.
- **Rule 92219 ("Possible DLL search order hijack") fires on Windows Update files.** These are false positives from files under `C:\Windows\SoftwareDistribution\Download\`. Tuning is planned, not done yet.

## Next steps

- [x] Run Atomic Red Team T1136.001 (create local account) and T1053.005 (scheduled task) (2026-12-07)
- [x] Write rule 100100 for scheduled task creation (2026-12-07)
- [ ] Rule for Windows Event 4698 to catch scheduled tasks created without `schtasks.exe` (Register-ScheduledTask, WMI)
- [ ] Triage a level 15 alert (rule 92213, executable dropped in a malware-common folder) and write it up
- [ ] Tune rule 92219 for Windows Update false positives
- [ ] Fix the ~9 s clock difference between wazuh-server and win11-endpoint (NTP)
- [ ] Draw the architecture diagram
