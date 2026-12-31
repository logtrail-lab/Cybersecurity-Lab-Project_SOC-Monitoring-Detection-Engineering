# Lab Project Write-up

**Lee Jia Wei** | Monitoring & Detection Engineering

*Project was done in a private lab. No company or customer data is shown.*

---

## Monitoring & Detection Engineering

### Summary

I built 6 detection rules in Elastic SIEM for a small Windows domain, mapped to MITRE ATT&CK, and tested each one with a simulated action, and all 6 triggered.

### Lab setup

- **Computers:** one domain controller (DC) and one domain-joined PC (soctester).
- **Logging:** Windows Advanced Audit Policy, set through Group Policy.
- **SIEM:** Elastic SIEM / Kibana.

### The 6 rules and test results

| Rule | MITRE ATT&CK | How I tested it | Triggered? |
|---|---|---|---|
| Suspicious PowerShell Command Line | T1059.001 | Ran an encoded, harmless command: `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA` | Yes |
| Sus-Local System Discovery | T1082 | Ran `systeminfo`. | Yes |
| Domain account/group discovery | T1087.002, T1069.002 | Listed domain users and groups: `net user /domain`, `net group /domain` | Yes |
| Persistence via Scheduled Task | T1053.005 | Created a test task. | Yes |
| Possible Kerberoasting Activity | T1558.003 | Requested a ticket for a test service account. | Yes |
| Archive Creation and Outbound Transfer | T1560.001, T1048 | Zipped a dummy file and copied it out. | Yes, after enabling Audit File Share |

### Example: Suspicious PowerShell Command Line

**Why it matters:** Attackers often encode PowerShell commands to hide what they do.

**Query:**

```
(event.code: "4688" and process.name: "powershell.exe" and process.command_line: (*-enc* or *-Enc* or *-ENC*))
or
(event.code: "4104" and powershell.file.script_block_text: (*DownloadString* or *FromBase64String* or *EncodedCommand*))
```

**What the alert showed:**

| Field | Value |
|---|---|
| Time | 2026-12-06 04:54:58 (UTC) |
| Computer / user | desktop-tvgfod0 / soctester |
| Started by | powershell.exe |
| Command Line | `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA` |
| Decoded | `whoami` |

### How I Investigated it

1. Decoded the command to see what it did.
2. Checked the parent process to identify which program started PowerShell, and whether that's normal for this user.
3. Searched the 30 minutes before and after the alert for logins and new processes on the same PC.
4. Searched whether any other computer ran the same command.

**Verdict:** Benign true positive for the rule. The rule worked correctly. The activity was harmless because it was my own test, and it only ran `whoami`, which shows the current user. No other activities were found.

**What I would do in a real SOC**
If the user did not expect this command, I would escalate to L2 with the decoded command, the parent process and the timeline (UTC+8), and follow the playbook on isolating the PC.

**What I learned**
An alert is only the start. I still need to check the user, the parent process and the command before deciding if it is harmful.
