# SOC Home Lab: Detecting and Triaging Attacks with Wazuh and Sysmon

A small security monitoring lab where I simulated three common attack techniques, checked whether my SIEM detected them, investigated the alerts, and wrote a custom rule to close a detection gap.

**Tools:** Wazuh, Sysmon, Windows Event Logs, VirtualBox, MITRE ATT&CK

## Results

| Test | MITRE ATT&CK | Log source | Wazuh rule | Level | Result |
|---|---|---|---|---|---|
| [Brute force (10 failed logons)](#test-1-brute-force-t1110) | T1110 | Windows Event 4625 | 60122, 60204 | 5, 10 | Detected |
| [Encoded PowerShell](#test-2-encoded-powershell-t1059001) | T1059.001 | Sysmon Event 1 | 100100 (custom) | 12 | No alert at first, detected after I added a rule |
| [New local account](#test-3-new-local-account-t1136001) | T1136.001 | Windows Event 4720 | 60109 | 8 | Detected |

I also triaged a level 15 alert that turned out to be a false positive. See the [incident note](#incident-note-critical-alert-triage).

## Lab setup

| Component | Details |
|---|---|
| SIEM | Wazuh 4.14.12 (official OVA) running in Oracle VirtualBox |
| Endpoint | My own Windows laptop with the Wazuh agent and Sysmon |
| Logs collected | Windows Security events and Sysmon events |

```
Windows laptop                          VirtualBox VM
+---------------------------+           +--------------------------+
| Sysmon + Windows Security | --------> | Wazuh manager            |
| Wazuh agent               |   agent   | Wazuh indexer, dashboard |
+---------------------------+           +--------------------------+
```

All tests were harmless simulations run only on my own device.

![Active agent](screenshots/01-agent-active.png)

## Repository contents

```
.
├── README.md
├── rules/
│   └── local_rules.xml    # custom rule 100100
└── screenshots/           # evidence for each test
```

## Test 1: Brute force (T1110)

I generated 10 failed logons with an account that does not exist:

```bat
for /L %i in (1,1,10) do net use \\127.0.0.1\IPC$ /user:fakeuser wrongpass
```

Wazuh logged the individual failures (rule 60122, level 5), then correlated them into a "Multiple Windows Logon Failures" alert (rule 60204, level 10).

![Failed logons](screenshots/03-failed-logins.png)
![Brute force alert](screenshots/04-brute-force-alert.png)

**The extra event:** I found 11 failed logons but had only created 10, so I investigated the other one. It was a local logon (type 2) with a wrong credential (`0xc000006a`) from before the test. It matched a sign-in I had mistyped. **Verdict: benign.**

**MITRE mapping:** Wazuh maps rule 60122 to T1531 (Account Access Removal). For this test, T1110 (Brute Force) describes the behavior better.

## Test 2: Encoded PowerShell (T1059.001)

Attackers often encode PowerShell commands to hide what they run. I ran a harmless encoded `whoami`:

```bat
powershell -enc dwBoAG8AYQBtAGkA
```

**Before:** my search for the encoded command line returned no alert, so nothing flagged the encoding itself. Rule 92213 also fired several times during the lab, but it reports a file being created, not an encoded command.

![Before the custom rule](screenshots/05-powershell-before.png)

**Fix:** I wrote a custom rule based on Sysmon process creation events ([rules/local_rules.xml](rules/local_rules.xml)):

```xml
<group name="local,sysmon,">
  <rule id="100100" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)powershell.*\s-enc</field>
    <description>Encoded PowerShell command detected</description>
    <mitre><id>T1059.001</id></mitre>
  </rule>
</group>
```

![Custom rule](screenshots/06-custom-rule.png)

**After:** I ran the same command again and the rule fired at level 12.

![After the custom rule](screenshots/07-powershell-after.png)

**To use this rule:** add it to `/var/ossec/etc/rules/local_rules.xml` on the Wazuh manager, then restart the manager with `sudo systemctl restart wazuh-manager`. The endpoint must be sending Sysmon events to Wazuh.

## Test 3: New local account (T1136.001)

Attackers can create accounts to keep access to a system. I created a test account, confirmed the alert, then removed the account:

```bat
net user labtest * /add
net user labtest /delete
```

Wazuh raised rule 60109 at level 8 from Windows Event 4720.

![New account alert](screenshots/08-new-user.png)

## Incident note: critical alert triage

| Field | Details |
|---|---|
| Alert | Rule 92213, level 15: Executable file dropped in folder commonly used by malware |
| Time | Dec 25, 2026, 23:17:29 UTC |
| Evidence | Sysmon Event 11: `powershell.exe` created `__PSScriptPolicyTest_hebe3mmt.bo3.ps1` in the user's Temp folder |
| Analysis | PowerShell creates files with this name to check its script policy. The process ran from its normal System32 path, and the time matched when I opened PowerShell. |
| Verdict | False positive |
| Action | Closed. A narrow tuning rule for this process and file name could reduce noise without disabling rule 92213. |

![False positive details](screenshots/02-false-positive.png)

## What I learned

- **Severity is not a verdict.** The first critical alert I triaged was a false positive.
- **Noisy rules need tuning.** Rule 92213 fired four times at level 15 in under an hour.
- **An empty search is a finding.** Testing showed me a gap I would not have known about.
- **Correlation adds context.** One failed logon is routine, but many in a short time deserve attention.
- **Event time and alert time can differ.** Some alerts arrived minutes after the activity, so I checked the original event time.

## Limitations and next steps

- The custom rule matches `-enc` and `-EncodedCommand`, but not shorter forms such as `-e`.
- The rule can also match harmless commands that use `-Encoding`, so the pattern needs tightening.
- The brute force test ran locally, not from a separate attacker machine.
- The lab has one endpoint and three tests.
- Next: retest detections automatically to catch rules that stop working over time.
