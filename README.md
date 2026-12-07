# home-soc-lab

> **Work in progress.** Last updated 7 December 2026.

A home SOC lab with Wazuh SIEM, Sysmon and Atomic Red Team. I run attack techniques on a Windows VM, see what Wazuh catches, and write my own rules for what it misses.

Found a gap: Wazuh only gave a level 3 alert for scheduled-task persistence (T1053.005). I wrote rule 100100 to catch it at level 10.

## Detections

My rules (in [configs/local_rules.xml](configs/local_rules.xml)):

| Rule ID | Level | Technique | Catches | Status |
|---|---|---|---|---|
| 100100 | 10 | T1053.005 Scheduled Task | `schtasks.exe /create` | Tested 2026-12-07 |
| 100101 | 5 | T1033 System Owner/User Discovery | `whoami.exe` | Tested 2026-12-06 |

Wazuh's built-in rules already caught T1136.001 (create local account). I ran Atomic test 4 (`net user /add`) and got rule 92040 (net1.exe user creation, level 12) and rule 60109 (account created, Security event 4720).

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

## Scheduled task test (T1053.005)

![Rule 100100 alert in Wazuh: scheduled task created via schtasks, level 10, T1053.005](screenshots/09-rule-100100-schtasks-alert.png)

Malware often creates a scheduled task so it runs again after a reboot. The AsyncRAT sample I looked at for uni did this with `schtasks /create /sc ONLOGON /RL HIGHEST`.

I ran Atomic Red Team T1053.005 test 2:

```
SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
```

With no rule of my own, Wazuh only gave rule 92032 ("Suspicious Windows cmd shell execution") at level 3, tagged as the wrong technique. Nothing said "persistence" ([08a](screenshots/08a-t1053-baseline-rule-92032.png)).

So I wrote rule 100100. It fires when `schtasks.exe` runs with `/create`, at level 10, tagged T1053.005. The alert shows the user and the full command. I ran the test again and it fired ([09](screenshots/09-rule-100100-schtasks-alert.png), [09a](screenshots/09a-rule-100100-fired-alert-list.png), [09b](screenshots/09b-rule-100100-process-fields.png)). It doesn't fire on `schtasks /delete`, which is what I wanted.

What I'd check if it fired for real:
- What started it (an installer is probably fine, cmd/PowerShell/Office is not)
- What the task runs, and from where (AppData or Temp is a red flag)
- When it runs (`ONLOGON` or `ONSTART` means it survives a reboot)
- Who ran it, and if it was elevated

Likely false positives: software installers and updaters, and admin scripts.

What it misses: tasks made with PowerShell's `Register-ScheduledTask` or WMI don't use `schtasks.exe`. Windows event 4698 should catch those, so that's my next rule.

## Evidence

- [01-wazuh-agent-active.png](screenshots/01-wazuh-agent-active.png): the agent `win11-endpoint` (10.0.2.3) showing as Active in the Wazuh dashboard.
- [02-rule-100101-whoami-alert.png](screenshots/02-rule-100101-whoami-alert.png): the rule 100101 alert opened in Wazuh, showing the image (whoami.exe), the parent process (powershell.exe), file hashes and integrity level High.
- [04-sysmon-event-viewer.png](screenshots/04-sysmon-event-viewer.png): the same whoami event as Sysmon Event ID 1 in Event Viewer on the endpoint.

Screenshots 02 and 04 show the same event from both ends: 04 is the raw log on the endpoint, 02 is that log after it reached the SIEM and matched my rule.
Matched on ProcessId 7452 and ProcessGuid. The Wazuh timestamp is the server's clock, which is about 9 s behind the endpoint's (NTP fix on my to-do list).

- [07a-t1136-alert-chain.png](screenshots/07a-t1136-alert-chain.png): the `net user /add` test showing up in both Sysmon (rule 92040) and the Security log (rule 60109).

More screenshots (search results, alert list, running services, VM snapshots) are in [screenshots/](screenshots/).

## Configs

- [configs/local_rules.xml](configs/local_rules.xml): goes on the Wazuh server at `/var/ossec/etc/rules/local_rules.xml` (rules 100100 and 100101).
- [configs/ossec-agent-localfile.xml](configs/ossec-agent-localfile.xml): added to the end of `C:\Program Files (x86)\ossec-agent\ossec.conf` on the endpoint so the agent also reads the Sysmon and PowerShell logs.
- [configs/powershell-logging.ps1](configs/powershell-logging.ps1): run once in an admin PowerShell on the endpoint to turn on Script Block Logging (4104) and Module Logging (4103).

## Problems I hit

- **whoami never showed up in Wazuh.** By default, Wazuh only stores events that match a rule of level 3 or higher. A plain Sysmon Event 1 only matches a level-0 base rule, so it was dropped. I wrote rule 100101 (level 5) to catch whoami.exe.
- **Endpoint clock was 30 minutes ahead.** The Windows VM was on Sydney time and I'm in Adelaide. I fixed it with `Set-TimeZone -Id "Cen. Australia Standard Time"` so the timelines on the endpoint and in Wazuh match.
- **The VMs couldn't see each other.** Plain VirtualBox NAT gives each VM its own isolated network. I switched both to a NAT Network.
- **Wazuh install hung.** I was installing Windows in the other VM at the same time and probably ran out of RAM (I didn't confirm it). I reran the install with only the server running.
- **Wazuh froze after I left the VMs running for a couple of hours.** The dashboard wouldn't load and SSH hung after the password. It wasn't memory (no out-of-memory errors in the logs). I think my laptop went to sleep. I reset the VM, and now I shut the VMs down when I'm not using them.
- **Invoke-AtomicTest stopped working after a reboot** ("running scripts is disabled"). The execution policy bypass only lasts for one PowerShell window, so I run it again each time I open a new one.
- **Rule 92219 ("Possible DLL search order hijack") fires on Windows Update files.** These are false positives from files under `C:\Windows\SoftwareDistribution\Download\`. Tuning is planned, not done yet.

## Next steps

- [x] Run Atomic Red Team T1136.001 (create local account) and T1053.005 (scheduled task) (2026-12-07)
- [x] Write rule 100100 for scheduled task creation (2026-12-07)
- [ ] Rule for Windows event 4698 (scheduled tasks made without schtasks.exe)
- [ ] Look into a level 15 alert (rule 92213) and write it up
- [ ] Tune rule 92219 for Windows Update false positives
- [ ] Fix the ~9 s clock difference between wazuh-server and win11-endpoint (NTP)
- [ ] Draw the architecture diagram
