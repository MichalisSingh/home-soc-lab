# home-soc-lab

> **Work in progress.** Last updated 28 December 2026.

A home SOC lab with Wazuh SIEM, Sysmon and Atomic Red Team. I run attack techniques on a Windows VM, see what Wazuh catches, and write my own rules for what it misses.

Found a gap: Wazuh only gave a level 3 alert for scheduled-task persistence (T1053.005). I wrote rule 100100 to catch it at level 10, then rule 100102 to catch tasks made without `schtasks.exe`.

## Detections

My rules (in [configs/local_rules.xml](configs/local_rules.xml)):

| Rule ID | Level | Technique | Catches | Status |
|---|---|---|---|---|
| 100100 | 10 | T1053.005 Scheduled Task | `schtasks.exe /create` | Tested 2026-12-07 |
| 100102 | 10 | T1053.005 Scheduled Task | Any new scheduled task (Windows event 4698), minus Microsoft's own | Tested 2026-12-12 |
| 100103 | 0 | Tuning | PowerShell policy test file, silences false positives from 92213 | Tested 2026-12-17 |
| 100104 | 0 | Tuning | Windows Update writing DLLs to its download folder, silences false positives from 92219 | Tested 2026-12-28 |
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

What it misses: tasks made with PowerShell's `Register-ScheduledTask` or WMI don't use `schtasks.exe`. Rule 100102 covers that (below).

## Scheduled task without schtasks (event 4698)

![Rule 100102 alert in Wazuh: scheduled task AtomicTask created by analyst, level 10](screenshots/10d-rule-100102-fired.png)

Rule 100100 watches one tool. Rule 100102 watches the result instead. Windows writes Security event 4698 ("A scheduled task was created") however the task was made. It's off by default, so I turned it on first ([10a](screenshots/10a-auditpol-4698-enabled.png)):

```
auditpol /set /subcategory:"Other Object Access Events" /success:enable
```

Then I ran Atomic Red Team T1053.005 test 4, which uses PowerShell's `Register-ScheduledTask` to make a task called AtomicTask that runs `calc.exe` at logon with admin rights.

Rule 100100 stayed quiet, as expected. Wazuh's built-in rule 60228 did catch event 4698, but only at level 4 and tagged with the general T1053 ([10b](screenshots/10b-t1053-test4-baseline-rule-60228.png)). The same search also showed tasks Windows made for itself at boot, like the OneDrive updater. So a level 10 alert on every 4698 would be noisy.

Rule 100102 builds on 60228. It raises the alert to level 10, tags it T1053.005, and skips task names that start with `\Microsoft\`, `\OneDrive `, `\SoftLanding\` or `\MicrosoftEdgeUpdate`. The alert shows the task name and who made it. I reran the test and it fired ([10c](screenshots/10c-4698-event-fields.png), [10d](screenshots/10d-rule-100102-fired.png), [10e](screenshots/10e-rule-100102-mitre-fields.png)).

What I'd check if it fired for real: the full task XML in `taskContent` (what it runs, when, and as who) and whether the user who made it should be making tasks.

Likely false positives: other software updaters that make tasks outside those folders (Chrome, Adobe). I'll add them to the skip list as I see them. A task made with schtasks fires both 100100 and 100102. I tested it on 28 Dec and the two alerts came in about a second apart ([14a](screenshots/14a-schtasks-fires-both-rules.png)). That's fine: one shows the command, the other shows the task itself.

Turns out the skip list never worked, all the way back to 12 Dec. It's the same double-backslash thing that broke my first try at 100103 (below). Wazuh stores the task name as `\\OneDrive...`, and my pattern expected one backslash.

To check, I made two harmless tasks that open notepad, set a year ahead: "OneDrive SkipTest", which should be skipped, and "SkipTestControl", which should fire. Before the fix both fired ([12a](screenshots/12a-rule-100102-skiplist-before-fix.png)). I changed the pattern to `\\+` on the Wazuh server, and then only SkipTestControl fired ([12b](screenshots/12b-rule-100102-skiplist-after-fix.png)). My mistake was only ever testing that 100102 fires, never that the skip list skips. Now I test both.

## Triage: level 15 alert 92213

![Rule 92213 alert list in Wazuh: level 15 alerts for executable files dropped in Temp](screenshots/11a-rule-92213-alert-list.png)

Wazuh's built-in rule 92213 ("Executable file dropped in folder commonly used by malware") is level 15. That's the highest level Wazuh has. It comes from Sysmon Event 11 (file created), and it had fired 30 times since 7 Dec. So I went through all of them.

For each one I asked two things: which program made the file (`image`), and what the file was and where it went (`targetFilename`).

All 30 were made by `powershell.exe` or `csc.exe`, and all of them landed in `C:\Users\analyst\AppData\Local\Temp`. Most were a file called `__PSScriptPolicyTest_<random>.ps1`. PowerShell writes this small test file every time it starts, to check the execution policy, and then deletes it. There was a burst of them on 7 Dec at 16:43, which is when I installed Atomic Red Team.

The one that made me stop was `csc.exe` (the C# compiler) writing a random-named DLL to Temp at 16:42 on 7 Dec ([11c](screenshots/11c-rule-92213-csc-dll-fields.png)). Attackers do this too. But PowerShell runs csc.exe whenever a script uses `Add-Type`, and the time matches the Atomic Red Team install. I wanted to see the parent process, but Sysmon Event 1 for it wasn't in Wazuh because no rule kept it. So I went on the timing.

Verdict: all 30 were false positives.

To cut the noise I wrote rule 100103. It's a level 0 child of 92213, so it doesn't make an alert. It only matches when the image is `powershell.exe` or `pwsh.exe` and the file is a `__PSScriptPolicyTest_*.ps1` in Temp. I left the csc.exe DLLs alerting on purpose.

To test it I opened new PowerShell windows. Before the rule, 92213 fired ([11d](screenshots/11d-rule-92213-before-tuning.png)). My first try at 100103 didn't match, so it fired again at 20:57 (see Problems I hit). After I loaded the fixed rule I opened 2 new PowerShell windows around 21:05, and 92213 didn't fire at all ([11e](screenshots/11e-rule-92213-after-tuning.png)).

## Tuning: Windows Update noise (92219)

![Rule 92219 alert list in Wazuh: 192 hits, all svchost.exe](screenshots/13a-rule-92219-alert-list.png)

Wazuh's built-in rule 92219 ("Possible DLL search order hijack", level 6) comes from Sysmon event 11 too. It fired 192 times in 30 days, and every one was `svchost.exe`. That's way too much for an alert anyone would actually read.

182 of them were Windows Update writing DLLs into `C:\Windows\SoftwareDistribution\Download` as SYSTEM ([13c](screenshots/13c-rule-92219-wu-fields.png)). The other 10 went to `C:\Windows\SystemTemp` and `apppatch` ([13b](screenshots/13b-rule-92219-odd-ones.png)). Those are rare, so I left them alerting.

Rule 100104 is level 0 and only matches when all three are true: the image is `svchost.exe`, the user is SYSTEM, and the file is in that Download folder.

Before the rule I got 15 hits in one burst ([13d](screenshots/13d-rule-92219-before-tuning.png)). After it there were no results ([13e](screenshots/13e-rule-92219-after-tuning.png)), but Windows Update hadn't written anything in that time (I checked the Sysmon log on the endpoint), so that doesn't prove much on its own.

I tried `wazuh-logtest` with the real event pasted in, but it decodes it as plain json, so the Windows rules never run. It doesn't work for Windows events.

So I did a control test instead. From an admin PowerShell I made an empty `fake.dll` in the same Download folder. It still alerted, as rule 92203 ("Executable file created by powershell"), because Wazuh picks one rule per event and that one is more specific. So other programs writing there still get caught.

![Control test: powershell.exe writing fake.dll into the Windows Update folder still alerts as rule 92203](screenshots/13f-control-fake-dll-still-alerts.png)

On 28 Dec I ran a real Windows Update and compared both sides. Sysmon on the endpoint logged 28 DLLs going into that folder ([13g](screenshots/13g-sysmon-wu-dll-count.png)). Wazuh had no 92219 alerts for them ([13h](screenshots/13h-rule-92219-quiet-after-real-update.png)). I also checked that the agent was still connected, and it had sent 245 other alerts in the same 2 hours ([13i](screenshots/13i-agent-still-reporting.png)). 138 of the alerts in that window came from Sysmon, including `svchost.exe` putting files in the same folder under rule 92217 ([13j](screenshots/13j-sysmon-logs-reaching-wazuh.png)). So the logs were getting through and the rule does what I wanted.

## Evidence

- [01-wazuh-agent-active.png](screenshots/01-wazuh-agent-active.png): the agent `win11-endpoint` (10.0.2.3) showing as Active in the Wazuh dashboard.
- [02-rule-100101-whoami-alert.png](screenshots/02-rule-100101-whoami-alert.png): the rule 100101 alert opened in Wazuh, showing the image (whoami.exe), the parent process (powershell.exe), file hashes and integrity level High.
- [04-sysmon-event-viewer.png](screenshots/04-sysmon-event-viewer.png): the same whoami event as Sysmon Event ID 1 in Event Viewer on the endpoint.
- [07a-t1136-alert-chain.png](screenshots/07a-t1136-alert-chain.png): the `net user /add` test showing up in both Sysmon (rule 92040) and the Security log (rule 60109).

Screenshots 02 and 04 show the same event from both ends: 04 is the raw log on the endpoint, 02 is that log after it reached the SIEM and matched my rule.
Matched on ProcessId 7452 and ProcessGuid. The Wazuh timestamp is the server's clock, which is about 9 s behind the endpoint's (NTP fix on my to-do list).

More screenshots (search results, alert list, running services, VM snapshots) are in [screenshots/](screenshots/).

## Configs

- [configs/local_rules.xml](configs/local_rules.xml): goes on the Wazuh server at `/var/ossec/etc/rules/local_rules.xml` (rules 100100 to 100104).
- [configs/ossec-agent-localfile.xml](configs/ossec-agent-localfile.xml): added to the end of `C:\Program Files (x86)\ossec-agent\ossec.conf` on the endpoint so the agent also reads the Sysmon and PowerShell logs.
- [configs/powershell-logging.ps1](configs/powershell-logging.ps1): run once in an admin PowerShell on the endpoint to turn on Script Block Logging (4104) and Module Logging (4103).

## Problems I hit

- **whoami never showed up in Wazuh.** By default, Wazuh only stores events that match a rule of level 3 or higher. A plain Sysmon Event 1 only matches a level-0 base rule, so it was dropped. I wrote rule 100101 (level 5) to catch whoami.exe.
- **Endpoint clock was 30 minutes ahead.** The Windows VM was on Sydney time and I'm in Adelaide. I fixed it with `Set-TimeZone -Id "Cen. Australia Standard Time"` so the timelines on the endpoint and in Wazuh match.
- **The VMs couldn't see each other.** Plain VirtualBox NAT gives each VM its own isolated network. I switched both to a NAT Network.
- **Wazuh install hung.** I was installing Windows in the other VM at the same time and probably ran out of RAM (I didn't confirm it). I reran the install with only the server running.
- **Wazuh froze after I left the VMs running for a couple of hours.** The dashboard wouldn't load and SSH hung after the password. It wasn't memory (no out-of-memory errors in the logs). I think my laptop went to sleep. I reset the VM, and now I shut the VMs down when I'm not using them.
- **Invoke-AtomicTest stopped working after a reboot** ("running scripts is disabled"). The execution policy bypass only lasts for one PowerShell window, so I run it again each time I open a new one.
- **Event 4698 alerts looked missing at first.** After booting the VMs the Wazuh indexer took a few minutes to start, and the agent sent the queued logs in one batch. The Windows clock was also about 7 minutes slow, so the times didn't match. `Get-WinEvent` on the endpoint showed the event was there. I fixed the clock with `w32tm /resync /force`.
- **Rule 92219 ("Possible DLL search order hijack") fires on Windows Update files.** These are false positives from files under `C:\Windows\SoftwareDistribution\Download\`. Rule 100104 now silences them (see above).
- **My first rule 100103 didn't match.** Wazuh stores Windows paths with double backslashes, so my pattern for the path never matched. I changed it to `\\+` (one or more backslashes) and then it worked. The same bug broke rule 100102's skip list, and I fixed it the same way.

## Next steps

- [ ] Fix the ~9 s clock difference between wazuh-server and win11-endpoint (NTP)
- [ ] Draw the architecture diagram
