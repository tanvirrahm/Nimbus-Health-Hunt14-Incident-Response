# 🛡️ Threat Hunt / Incident Response Report: Operation Another Day, Part Two

**Organization:** Nimbus Health\
**Hunt:** Hunt 14 --- Another Day, Part Two\
**Analyst:** Golam Tanvir Rahman\
**Environment:** Microsoft Sentinel / Microsoft Defender for Endpoint\
**Workspace:** `law-cyber-range`\
**Primary Host:** `nh-wks-it-01`\
**Account Under Review:** `m.reed`\
**Investigation Window:** 25--30 May 2026\
**Incident Type:** External Valid-Account Compromise / Credential Reuse
/ Data Exfiltration

------------------------------------------------------------------------

## 📑 Table of Contents

-   [🧠 Scenario Overview](#scenario-overview)
-   [🎯 Executive Summary](#executive-summary)
-   [🔎 Investigation Scope](#investigation-scope)
-   [🔍 Investigation Findings](#investigation-findings)
    -   [1. OSINT Identified the Target](#finding-1)
    -   [2. Credential Exposure and Reuse](#finding-2)
    -   [3. Separating the Intruder From Internet Noise](#finding-3)
    -   [4. Remote Interactive Access](#finding-4)
    -   [5. First Hands-on-Keyboard Reconnaissance](#finding-5)
    -   [6. OneDrive Deletion Was Not Attacker Cleanup](#finding-6)
    -   [7. Network and Domain Enumeration](#finding-7)
    -   [8. Access Beyond the User's Role](#finding-8)
    -   [9. Local Data Staging](#finding-9)
    -   [10. Archive Creation](#finding-10)
    -   [11. RDP Channel Checked Before Exfiltration](#finding-11)
    -   [12. Confirmed Data Exfiltration](#finding-12)
    -   [13. Persistence Investigation --- Negative
        Finding](#finding-13)
    -   [14. No Lateral Execution on the File Server](#finding-14)
    -   [15. Privacy / Data-Exposure Impact](#finding-15)
-   [⏱️ Reconstructed Timeline](#timeline)
-   [🧩 MITRE ATT&CK Mapping](#mitre)
-   [💠 Diamond Model Summary](#diamond-model)
-   [🔗 Key Evidence Relationships](#evidence-relationships)
-   [🚨 Incident Classification](#incident-classification)
-   [🛡️ Containment and Incident Response Actions](#incident-response)
-   [🔭 Detection Opportunities](#detection)
-   [📚 KQL Query Appendix](#kql)
-   [📸 Recommended GitHub Screenshot Layout](#screenshots)
-   [✅ Conclusion](#conclusion)
-   [🧠 Lessons Learned](#lessons-learned)

------------------------------------------------------------------------

<a id="scenario-overview"></a>

## 🧠 Scenario Overview

Nimbus Health expanded rapidly after a nearby industrial park increased
patient volume, billing activity, HR onboarding, clinical workload, and
IT support demand. New employees were placed on existing shared
departmental workstations while access governance lagged behind the
organization's growth.

The investigation focused on **Mason Reed (`m.reed`)**, a recently hired
IT Support Technician. His assigned access was limited to the IT
workstation, IT share, and limited workstation support. During an
external credential-exposure review, his public identity and historical
breach exposure were identified. Endpoint telemetry then showed a small
number of targeted authentication failures against his account followed
by successful remote access.

The hunt reconstructed the activity from OSINT exposure through
authentication, interactive discovery, unauthorized HR access, local
staging, archive creation, and exfiltration through an RDP redirected
drive.

> **Scope discipline:** All hunting queries were bound to the May 2026
> window and `nh-wks-it-01` to avoid mixing this incident with older
> Nimbus activity or unrelated internet brute-force noise.

------------------------------------------------------------------------

<a id="executive-summary"></a>

## 🎯 Executive Summary

The investigation determined that this was **not a curious new employee
exploring beyond his role**. It was an **external hands-on-keyboard
compromise of the valid `m.reed` account**.

Public OSINT exposed Mason Reed's identity, employer, role, and personal
email address. Breach-exposure evidence showed that his email appeared
in credential-stuffing datasets containing email/password combinations.
The authentication pattern was low-volume and targeted rather than
indiscriminate brute force: the source `116.45.242.115` generated only
three failed logons before successful authentication. A successful
`RemoteInteractive` session followed, and the same account later
established another remote session from `45.131.194.61`.

Once interactive access was established, the operator used native
Windows commands to orient themselves, enumerate the environment,
identify the Nimbus file server, enumerate domain users/groups, and
specifically query the `NH-HR-Users` group. The operator then opened HR
material from `\\NH-FS-01\HR` despite the account being authorized only
for IT resources.

The collected material was staged locally in:

`C:\Users\m.reed\Documents\SupportReview\`

The staging directory contained, among other files:

-   `access_request_queue_20260526.csv`
-   `employee_record_EMP-87291_20260527.txt`
-   `access_review_notes_20260528.txt`

The staged material was compressed into:

`C:\Users\m.reed\Documents\support_review_202605.zip`

Before transfer, the operator explicitly enumerated the RDP client
resource using:

`net  view \\tsclient`

The archive was then created on the redirected client drive at:

`\\tsclient\G\Temp\NimbusSupport\support_review_202605.zip`

This provides a direct evidence chain for **collection → staging →
archive → RDP redirected-drive exfiltration**.

No attacker-created persistence was identified. Scheduled-task and
service activity observed during the window was attributable to
legitimate Windows, Microsoft Defender, Group Policy, and OneDrive
behavior. There was also no evidence that `m.reed` executed processes on
`NH-FS-01`; the HR material was reached remotely through the network
share while the operator remained on `nh-wks-it-01`.

The incident should therefore be treated as a **valid-account compromise
caused by credential reuse**, followed by unauthorized access to
HR/personnel information and confirmed data exfiltration.

------------------------------------------------------------------------

<a id="investigation-scope"></a>

## 🔎 Investigation Scope

  ---------------------------------------------------------------------
  Item                               Value
  ---------------------------------- ----------------------------------
  Workspace                          `law-cyber-range`

  Primary endpoint                   `nh-wks-it-01`

  User                               `m.reed`

  Department                         IT

  Role                               IT Support Technician

  Privilege                          Standard User

  Authorized access                  IT workstation, IT share, limited
                                     workstation support

  File server                        `NH-FS-01`

  Window                             25--30 May 2026

  Primary telemetry                  `DeviceLogonEvents`,
                                     `DeviceProcessEvents`,
                                     `DeviceFileEvents`, `DeviceEvents`
  ---------------------------------------------------------------------

------------------------------------------------------------------------

<a id="investigation-findings"></a>

# 🔍 Investigation Findings

<a id="finding-1"></a>

## 1. OSINT Identified the Target

Mason Reed's public professional profile exposed several pieces of
information useful to an attacker:

-   Full name: Mason Reed
-   Employer: Nimbus Health
-   Position: IT Support Technician
-   Recent start date / new-hire status
-   Personal email address: `mason.reed@hotmail.com`
-   Windows/Active Directory support experience

The Nimbus role matrix independently identifies `m.reed` as a recently
hired IT Support Technician with limited IT access.

### Why It Matters

The public profile allowed an attacker to connect a real person to
Nimbus Health and identify a plausible corporate username. The personal
email address could then be checked against breach-exposure datasets.

**Evidence:** Mason Reed public professional profile identifying his Nimbus Health role and personal email address.

![Evidence 01](images/01-mason-reed-osint.png)

**Evidence:** Nimbus Health role matrix showing `m.reed` as a new IT Support Technician with IT-only access and Standard User privileges.

![Evidence 02](images/02-role-matrix.png)

------------------------------------------------------------------------

<a id="finding-2"></a>

## 2. Credential Exposure and Reuse

The breach evidence showed Mason Reed's personal email in multiple
historical exposures. The most relevant exposure was credential-stuffing
data containing **email addresses and passwords**, which is directly
usable when a victim reuses a password on another account.

The older MySpace exposure was less useful for proving a currently
reusable password because the historical dataset contained truncated
password hashes rather than a directly reusable modern credential.

### Finding

**Root access mechanism:** credential reuse from previously exposed
credentials.

**Evidence:** Credential-stuffing exposure showing email/password data that can support password reuse.

![Evidence 03](images/03-credential-exposure.png)

------------------------------------------------------------------------

<a id="finding-3"></a>

## 3. Separating the Intruder From Internet Noise

The host was exposed to substantial background authentication noise.
Instead of treating every failure as malicious activity related to this
incident, authentication events were summarized by account and source.

### KQL --- User-Based Failed/Successful Logon Counts

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceLogonEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| summarize
    Failed = countif(ActionType contains "Failed"),
    Success = countif(ActionType contains "Success")
    by AccountName
| where Failed > 0 or Success > 0
| order by Failed desc
```

### KQL --- Targeted Authentication Activity for Reed

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceLogonEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where AccountName contains "reed"
| project TimeGenerated, ActionType, AccountName, LogonType,
          RemoteIP, RemoteDeviceName, InitiatingProcessFileName
| order by TimeGenerated asc
```

### Confirmed Authentication Sequence

  Time                  Result    Type                  Source
  --------------------- --------- --------------------- ------------------
  May 28 19:26:21       Failed    Network               `116.45.242.115`
  May 28 19:27:14       Failed    Network               `116.45.242.115`
  May 28 19:27:52       Failed    Network               `116.45.242.115`
  May 28 19:28:22--23   Success   Network               `116.45.242.115`
  May 28 19:28:27       Success   `RemoteInteractive`   `116.45.242.115`

The same source produced **three targeted failures and then successful
authentication**. This is materially different from a broad password
spray or high-volume brute-force campaign and aligns with an attacker
testing a credential they already possessed.

**Evidence:** Three targeted failed logons from `116.45.242.115` followed by successful authentication.

![Evidence 04](images/04-targeted-logons.png)

------------------------------------------------------------------------

<a id="finding-4"></a>

## 4. Remote Interactive Access

The successful interactive logon type was:

`RemoteInteractive`

This indicates that the account was used through a remote interactive
Windows session rather than somebody physically sitting at the
workstation.

### KQL --- Identify Successful Remote Logons

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceLogonEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where AccountName contains "reed"
| where ActionType contains "Success"
| project TimeGenerated, AccountName, LogonType,
          RemoteIP, RemoteDeviceName
| order by TimeGenerated asc
```

### Source Addresses

**Initial source:** `116.45.242.115`

**Second source:** `45.131.194.61`

At **19:40:59 on May 28**, a new `RemoteInteractive` session was
established from `45.131.194.61`. This explains the approximately
ten-minute gap between the first and second operator command bursts.

**Evidence:** Authentication timeline showing the change from `116.45.242.115` to the second external source `45.131.194.61`.

![Evidence 05](images/05-rdp-source-change.png)

------------------------------------------------------------------------

<a id="finding-5"></a>

## 5. First Hands-on-Keyboard Reconnaissance

The session opened before the operator began issuing commands. Windows,
Edge, and OneDrive generated first-run activity between logon and the
first deliberate command.

The first clear hands-on-keyboard activity began at approximately
**19:30:14**.

### Confirmed Initial Recon Burst

``` text
whoami
hostname
ipconfig  /all
whoami  /groups
```

These commands answer four immediate questions an operator commonly asks
after obtaining access:

1.  Who am I?
2.  What host am I on?
3.  What is the network configuration?
4.  What security groups does this account belong to?

### KQL --- Process Timeline

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| project TimeGenerated, FileName, InitiatingProcessAccountName,
          ProcessCommandLine, InitiatingProcessCommandLine,
          IsProcessRemoteSession
| order by TimeGenerated asc
```

**Evidence:** Initial hands-on-keyboard reconnaissance: `whoami`, `hostname`, `ipconfig /all`, and `whoami /groups`.

![Evidence 06](images/06-initial-recon.png)

------------------------------------------------------------------------

<a id="finding-6"></a>

## 6. OneDrive Deletion Was Not Attacker Cleanup

A file deletion initially appeared suspicious:

``` text
"cmd.exe" /q /c del /q "C:\Users\m.reed\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"
```

However, the surrounding process sequence showed OneDrive
first-run/update activity, including:

`OneDriveSetup.exe ... /removeNonCurrentVersions`

The deletion therefore aligns with **legitimate OneDrive setup/update
housekeeping**, not attacker anti-forensics.

### Why It Matters

Threat hunting requires distinguishing malicious activity from normal
operating-system/application behavior. Treating every deletion as
attacker cleanup would produce a false conclusion.

**Evidence:** OneDrive first-run/update activity associated with the setup-file deletion, supporting benign housekeeping rather than attacker cleanup.

![Evidence 07](images/07-onedrive-cleanup.png)

------------------------------------------------------------------------

<a id="finding-7"></a>

## 7. Network and Domain Enumeration

The second command burst expanded from local orientation to network and
Active Directory discovery.

### File Server Enumeration

Exact command observed:

``` text
net  view \\NH-FS-01
```

This shows deliberate enumeration of the Nimbus file server.

### HR Group Enumeration

Exact command observed:

``` text
net  group "NH-HR-Users" /domain
```

This is significant because `m.reed` was an IT Support Technician and
did not have an HR role.

Other observed domain enumeration included variants of:

``` text
net  user/domain
net  user
net  user /domain
net  group /domain
```

### KQL --- Network / Domain Discovery

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where ProcessCommandLine contains "net"
| project TimeGenerated, FileName, ProcessCommandLine,
          InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by TimeGenerated asc
```

**Evidence:** Network/domain enumeration including `net  view \\NH-FS-01`.

![Evidence 08](images/08-file-server-enumeration.png)

**Evidence:** Domain-group enumeration targeting `"NH-HR-Users"`.

![Evidence 09](images/09-hr-group-enumeration.png)

------------------------------------------------------------------------

<a id="finding-8"></a>

## 8. Access Beyond the User's Role

The role matrix restricts `m.reed` to the IT workstation, IT share, and
limited workstation support.

Despite this, the operator opened:

`access_request_queue_20260526.csv`

from the HR share:

`\\NH-FS-01\HR\2026-05\AccessRequests\access_request_queue_20260526.csv`

The command observed was:

``` text
notepad  \\NH-FS-01\HR\2026-05\AccessRequests\access_request_queue_20260526.csv
```

The operator also opened legitimate IT material first, including support
and workstation-build notes, before crossing into the HR share.

### KQL --- Locate Cross-Department File Access

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where ProcessCommandLine contains @"\\NH-FS-01"
| project TimeGenerated, FileName, ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

**Evidence:** Unauthorized access to `access_request_queue_20260526.csv` on the HR share after legitimate IT files were opened.

![Evidence 10](images/10-hr-file-access.png)

------------------------------------------------------------------------

<a id="finding-9"></a>

## 9. Local Data Staging

The operator gathered material locally before exfiltration.

### Confirmed Staging Folder

`C:\Users\m.reed\Documents\SupportReview\`

### Staged Files

``` text
access_request_queue_20260526.csv
employee_record_EMP-87291_20260527.txt
access_review_notes_20260528.txt
```

The presence of `employee_record_EMP-87291_20260527.txt` is especially
important because it indicates that **employee/personnel information**
was included in the collected data.

### KQL --- File Staging

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceFileEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where FolderPath contains "SupportReview"
| project TimeGenerated, ActionType, FileName, FolderPath,
          InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by TimeGenerated asc
```

**Evidence:** HR/personnel material copied into `C:\Users\m.reed\Documents\SupportReview\`.

![Evidence 11](images/11-data-staging.png)

------------------------------------------------------------------------

<a id="finding-10"></a>

## 10. Archive Creation

At **19:55:27**, PowerShell created:

`C:\Users\m.reed\Documents\support_review_202605.zip`

The timing directly follows creation of the staged files and precedes
enumeration of the RDP redirected resource.

### KQL --- Archive Creation

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceFileEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where FileName contains "support_review_202605"
| project TimeGenerated, ActionType, FileName, FolderPath,
          InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by TimeGenerated asc
```

**Evidence:** Creation of `support_review_202605.zip` before transfer.

![Evidence 12](images/12-archive-creation.png)

------------------------------------------------------------------------

<a id="finding-11"></a>

## 11. RDP Channel Checked Before Exfiltration

Before the archive was transferred, the operator ran:

``` text
net  view \\tsclient
```

`\\tsclient` represents resources redirected from the RDP client into
the remote Windows session. The fact that the operator checked this
resource immediately before the archive appeared on the redirected drive
demonstrates intentional preparation for exfiltration rather than an
accidental or opportunistic copy.

### KQL --- RDP Resource Enumeration

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where ProcessCommandLine contains "tsclient"
| project TimeGenerated, ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

**Evidence:** Operator checks the RDP redirected resource with `net  view \\tsclient` before exfiltration.

![Evidence 13](images/13-tsclient-enumeration.png)

------------------------------------------------------------------------

<a id="finding-12"></a>

## 12. Confirmed Data Exfiltration

At **19:57:17**, the archive appeared at:

`\\tsclient\G\Temp\NimbusSupport\support_review_202605.zip`

This establishes the final transfer path from the compromised Nimbus
workstation to a drive redirected through the attacker's RDP session.

### KQL --- Trace the Archive

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceFileEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where FileName contains "support_review_202605"
| project TimeGenerated, ActionType, FileName, FolderPath,
          InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by TimeGenerated asc
```

### Exfiltration Chain

``` text
\\NH-FS-01\HR
        ↓
C:\Users\m.reed\Documents\SupportReview\
        ↓
C:\Users\m.reed\Documents\support_review_202605.zip
        ↓
net  view \\tsclient
        ↓
\\tsclient\G\Temp\NimbusSupport\support_review_202605.zip
```

**Evidence:** Archive appears on the redirected RDP client drive under `\\tsclient\G\Temp\NimbusSupport\`.

![Evidence 14](images/14-rdp-exfiltration.png)

------------------------------------------------------------------------

<a id="finding-13"></a>

## 13. Persistence Investigation --- Negative Finding

Management needed to know whether the attacker could regain access
without the password.

The hunt therefore examined scheduled tasks, services, and
persistence-like events instead of assuming that the presence of
`schtasks.exe` meant persistence.

### Observed `schtasks.exe`

``` text
schtasks.exe /query /v /fo CSV
```

These commands ran as `SYSTEM` with `mssense.exe` as the parent. They
**queried** scheduled tasks; they did not create attacker tasks.

### KQL --- Scheduled Task Commands

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where ProcessCommandLine contains "schtasks"
| project TimeGenerated, AccountName, FileName,
          ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated asc
```

### KQL --- Persistence-Relevant Device Events

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where ActionType in (
    "ServiceInstalled",
    "ScheduledTaskCreated",
    "ScheduledTaskUpdated",
    "ScheduledTaskDeleted",
    "WmiBindEventFilterToConsumer"
)
| project TimeGenerated, ActionType,
          InitiatingProcessAccountName,
          InitiatingProcessFileName,
          AdditionalFields
| order by TimeGenerated asc
```

The created scheduled tasks were attributable to legitimate components
such as **Windows Group Policy and OneDrive**. Service events were
associated with normal Windows service activity, and no operator-created
persistence mechanism was identified.

### Conclusion

**No operator persistence established; persistence-looking entries
belonged to legitimate Windows/Microsoft/OneDrive activity.**

**Evidence:** `schtasks.exe /query /v /fo CSV` runs as SYSTEM under `mssense.exe`, supporting legitimate telemetry collection rather than attacker persistence.

![Evidence 15](images/15-benign-scheduled-tasks.png)

**Evidence:** Service-install events are associated with the workstation account and `svchost.exe`, not the compromised user.

![Evidence 16](images/16-service-review.png)

------------------------------------------------------------------------

<a id="finding-14"></a>

## 14. No Lateral Execution on the File Server

The operator enumerated `NH-FS-01` and accessed its shares, but this did
**not** establish that the attacker executed code on the file server.

### KQL --- Test the Lateral-Execution Hypothesis

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains "NH-FS-01"
| where AccountName contains "reed"
    or InitiatingProcessAccountName contains "reed"
| project TimeGenerated, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessAccountName
| order by TimeGenerated asc
```

No evidence showed `m.reed` executing processes on `NH-FS-01`.

The HR files were instead reached through the **network share** from the
compromised IT workstation.

### Conclusion

**No file-server execution; HR files were accessed through the network
share.**

This distinction matters because accessing a remote SMB/share resource
is not equivalent to lateral execution on the server.

------------------------------------------------------------------------

<a id="finding-15"></a>

## 15. Privacy / Data-Exposure Impact

The staging evidence includes:

`employee_record_EMP-87291_20260527.txt`

A personnel record implies **employee personal information / PII** was
included in the material that left the Nimbus estate.

This elevates the incident beyond a routine internal IT security issue.
Nimbus should trigger its **privacy-breach assessment and applicable
notification/reporting process**, with the exact legal/regulatory
notification requirements determined by the organization's jurisdiction,
the contents of the record, and its privacy/legal obligations.

------------------------------------------------------------------------

<a id="timeline"></a>

# ⏱️ Reconstructed Timeline

  -----------------------------------------------------------------------
  Time --- May 28, 2026              Activity
  ---------------------------------- ------------------------------------
  19:26:21                           Targeted failed authentication from
                                     `116.45.242.115`

  19:27:14                           Second targeted failure

  19:27:52                           Third targeted failure

  19:28:22--23                       Network authentication succeeds

  19:28:27                           `RemoteInteractive` session
                                     established from `116.45.242.115`

  19:28--19:30                       Windows/Edge/OneDrive first-run
                                     activity

  19:30:14                           `whoami` --- first clear
                                     hands-on-keyboard command

  19:30:20                           `hostname`

  19:30:39                           `ipconfig  /all`

  19:31:04                           `whoami  /groups`

  19:40:59                           Second `RemoteInteractive` session
                                     from `45.131.194.61`

  19:41:16                           Second command burst begins; network
                                     enumeration

  19:43:19                           `net  view \\NH-FS-01`

  19:44--19:45                       User/domain/group enumeration

  19:46:23                           `net  group "NH-HR-Users" /domain`

  19:49:21                           IT support notes opened

  19:50:00                           IT workstation-build notes opened

  19:50:56                           Unauthorized HR CSV opened from
                                     `\\NH-FS-01\HR`

  19:53:07                           HR CSV staged in `SupportReview`

  19:54:15                           Employee personnel record staged

  19:54:38                           Access-review notes staged

  19:55:27                           `support_review_202605.zip` created
                                     locally

  19:56:12                           `net  view \\tsclient`

  19:57:17                           Archive appears on redirected RDP
                                     drive
  -----------------------------------------------------------------------

------------------------------------------------------------------------

<a id="mitre"></a>

# 🧩 MITRE ATT&CK Mapping

  -----------------------------------------------------------------------------------------------
  Finding            Tactic         Technique        Evidence
  ------------------ -------------- ---------------- --------------------------------------------
  Compromised valid  Initial Access **T1078 ---      `m.reed` credentials successfully used
  account            / Defense      Valid Accounts** remotely
                     Evasion                         

  Remote interactive Lateral        **T1021.001 ---  `RemoteInteractive` sessions from external
  access             Movement /     Remote Services: IPs
                     Remote         RDP**            
                     Services                        

  System owner       Discovery      **T1033 ---      `whoami`
  discovery                         System           
                                    Owner/User       
                                    Discovery**      

  System name        Discovery      **T1033/T1082    `hostname`
  discovery                         context**        

  Network            Discovery      **T1016 ---      `ipconfig /all`
  configuration                     System Network   
  discovery                         Configuration    
                                    Discovery**      

  Permission/group   Discovery      **T1069 ---      `whoami /groups`, `net group`
  discovery                         Permission       
                                    Groups           
                                    Discovery**      

  Network share      Discovery      **T1135 ---      `net view \\NH-FS-01`, `net view \\tsclient`
  discovery                         Network Share    
                                    Discovery**      

  Account discovery  Discovery      **T1087.002 ---  `net user /domain`
                                    Domain Account** 

  Remote share       Collection     **T1039 --- Data HR file read from `\\NH-FS-01\HR`
  collection                        from Network     
                                    Shared Drive**   

  Local staging      Collection     **T1074.001 ---  `C:\Users\m.reed\Documents\SupportReview\`
                                    Local Data       
                                    Staging**        

  Archive collected  Collection     **T1560.001 ---  `support_review_202605.zip`
  data                              Archive via      
                                    Utility**        

  Exfiltration       Exfiltration   **T1048 /        Archive copied to `\\tsclient\G\...`
  through RDP                       remote-session   
                                    transfer         
                                    context**        
  -----------------------------------------------------------------------------------------------

> **Note:** The report maps only techniques supported by observed
> behavior. No persistence technique is assigned because
> attacker-established persistence was not found.

------------------------------------------------------------------------

<a id="diamond-model"></a>

# 💠 Diamond Model Summary

  ---------------------------------------------------------------------
  Feature                            Details
  ---------------------------------- ----------------------------------
  **Adversary**                      External hands-on-keyboard
                                     operator using previously
                                     exposed/reused credentials

  **Capability**                     Valid-account authentication, RDP
                                     access, native Windows discovery
                                     commands, network-share access,
                                     local staging/compression, RDP
                                     drive redirection

  **Infrastructure**                 Source IPs `116.45.242.115` and
                                     `45.131.194.61`; RDP redirected
                                     client storage via `\\tsclient`

  **Victim**                         Nimbus Health; compromised
                                     identity `m.reed`; primary
                                     endpoint `nh-wks-it-01`;
                                     HR/personnel information exposed
  ---------------------------------------------------------------------

------------------------------------------------------------------------

<a id="evidence-relationships"></a>

# 🔗 Key Evidence Relationships

``` text
Public professional profile
        ↓
Personal identity + employer + role + email
        ↓
Historical credential exposure
        ↓
Password reuse against corporate account
        ↓
3 targeted failures → successful authentication
        ↓
RemoteInteractive session
        ↓
Hands-on-keyboard discovery
        ↓
NH-FS-01 + domain/HR enumeration
        ↓
Unauthorized HR share access
        ↓
Local SupportReview staging
        ↓
ZIP archive
        ↓
\\tsclient enumeration
        ↓
RDP redirected-drive exfiltration
```

------------------------------------------------------------------------

<a id="incident-classification"></a>

# 🚨 Incident Classification

**Severity:** High

### Basis

-   Valid corporate account compromised
-   External interactive access confirmed
-   Unauthorized cross-department access
-   HR/personnel information collected
-   Data staged and compressed
-   Exfiltration confirmed
-   Multiple attacker source IPs observed
-   No evidence of malware required for the intrusion
-   No attacker persistence identified
-   No evidence of process execution on the file server

### Root Cause

**Credential reuse following external credential exposure**, combined
with remote access that accepted the compromised valid account.

The evidence does **not** support classifying this as a genuine insider
incident merely because `m.reed` is a new employee. The remote source
addresses, `RemoteInteractive` logons, targeted authentication pattern,
and subsequent hands-on-keyboard activity support external control of
the account.

------------------------------------------------------------------------

<a id="incident-response"></a>

# 🛡️ Containment and Incident Response Actions

## Immediate Containment

1.  **Disable or suspend `m.reed` and revoke active sessions/tokens.**
2.  **Terminate active RDP sessions** associated with the account.
3.  **Block or investigate the confirmed external source IPs**:
    -   `116.45.242.115`
    -   `45.131.194.61`
4.  **Isolate `nh-wks-it-01`** if the incident is still active or
    forensic preservation is required.
5.  Preserve MDE/Sentinel telemetry and endpoint evidence before
    remediation.

### Why Password Reset Alone Is Insufficient

A password reset changes the credential but should not be treated as
complete containment of already authenticated activity. Existing
sessions or authentication artifacts may remain usable depending on the
authentication mechanism and environment.

The first containment objective is therefore to **disable/restrict the
compromised identity and revoke active access**, then rotate the
password.

------------------------------------------------------------------------

## Credential Remediation

-   Reset the corporate password after session revocation.
-   Require a unique password that is not reused on personal services.
-   Enforce MFA for remote access.
-   Review other Nimbus accounts for known credential exposure.
-   Consider blocking passwords found in known-compromised password
    datasets.
-   Review RDP exposure and access-control policy.

------------------------------------------------------------------------

## Access-Control Remediation

The compromised standard user could reach an HR share despite being
assigned only IT access.

Nimbus should:

-   Review ACLs on `\\NH-FS-01\HR`.
-   Validate group membership for `NH-HR-Users`.
-   Enforce least privilege between departmental shares.
-   Audit inherited permissions and broad groups.
-   Remove unnecessary cross-department access.
-   Periodically reconcile HR role assignments with AD/file-share
    permissions.

------------------------------------------------------------------------

## Endpoint / Persistence Remediation

Although no operator persistence was found:

-   Validate scheduled tasks, services, WMI subscriptions, Run/RunOnce
    keys, startup folders, and new local/domain accounts.
-   Compare persistence surfaces against a known-good baseline.
-   Preserve the OneDrive/Group Policy evidence showing that the
    observed entries were legitimate.
-   Continue monitoring `m.reed` and `nh-wks-it-01` after containment
    for recurrence.

------------------------------------------------------------------------

## Data-Loss / Privacy Response

Because a personnel record was staged and the archive was exfiltrated:

-   Treat the event as a **confirmed data-loss incident**.
-   Identify every file included in `support_review_202605.zip`.
-   Determine exactly what employee personal information was exposed.
-   Notify Nimbus privacy/legal leadership.
-   Perform the organization's required privacy-breach risk assessment.
-   Determine applicable regulatory and individual notification
    obligations.
-   Document the known exfiltration path and affected records.

------------------------------------------------------------------------

<a id="detection"></a>

# 🔭 Detection Opportunities

## 1. Low-Volume Failure Followed by Remote Success

Alert when a user receives a small burst of failed authentication
attempts from one external IP followed shortly by a successful
`RemoteInteractive` logon.

## 2. New Remote Source for Same Account

Alert when the same account establishes remote interactive sessions from
materially different external source IPs within a short interval.

## 3. Department Boundary Violations

Correlate identity role/department with access to sensitive departmental
shares. An IT support standard user accessing HR personnel data should
produce a high-confidence anomaly.

## 4. RDP Redirected-Drive Exfiltration

Monitor file creation under paths containing:

``` text
\\tsclient\
```

especially following local staging or archive creation.

## 5. Discovery Burst After RDP Logon

Detect short sequences containing combinations of:

``` text
whoami
hostname
ipconfig
net user
net group
net view
```

within minutes of a remote interactive logon.

------------------------------------------------------------------------

<a id="kql"></a>

# 📚 KQL Query Appendix

## A. Baseline Account Authentication Counts

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceLogonEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| summarize
    Failed = countif(ActionType contains "Failed"),
    Success = countif(ActionType contains "Success")
    by AccountName
| where Failed > 0 or Success > 0
| order by Failed desc
```

## B. Reed Authentication Timeline

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceLogonEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where AccountName contains "reed"
| project TimeGenerated, ActionType, AccountName,
          LogonType, RemoteIP, RemoteDeviceName,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

## C. Targeted Source Authentication Count

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceLogonEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where AccountName contains "reed"
| where RemoteIP contains "116.45.242.115"
| summarize
    Failed = countif(ActionType contains "Failed"),
    Success = countif(ActionType contains "Success")
```

## D. Reed Process Timeline

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| project TimeGenerated, FileName,
          InitiatingProcessAccountName,
          ProcessCommandLine,
          InitiatingProcessCommandLine,
          IsProcessRemoteSession
| order by TimeGenerated asc
```

## E. Native Recon Commands

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where FileName contains "whoami"
    or FileName contains "hostname"
    or FileName contains "ipconfig"
    or FileName contains "net.exe"
    or FileName contains "net1.exe"
| project TimeGenerated, FileName,
          ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

## F. File-Server / Network Share Enumeration

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where ProcessCommandLine contains "net"
| where ProcessCommandLine contains "view"
| project TimeGenerated, ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

## G. HR Group Enumeration

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where ProcessCommandLine contains "HR"
| project TimeGenerated, FileName,
          ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

## H. Network File Access

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where ProcessCommandLine contains @"\\NH-FS-01"
| project TimeGenerated, FileName,
          ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

## I. File Staging

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceFileEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where FolderPath contains "SupportReview"
| project TimeGenerated, ActionType, FileName,
          FolderPath, InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by TimeGenerated asc
```

## J. Archive / Exfiltration Trace

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceFileEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where FileName contains "support_review_202605"
| project TimeGenerated, ActionType, FileName,
          FolderPath, InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by TimeGenerated asc
```

## K. RDP Redirected Resource Enumeration

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where InitiatingProcessAccountName contains "reed"
| where ProcessCommandLine contains "tsclient"
| project TimeGenerated, ProcessCommandLine,
          InitiatingProcessFileName
| order by TimeGenerated asc
```

## L. Scheduled-Task Review

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where ProcessCommandLine contains "schtasks"
| project TimeGenerated, AccountName, FileName,
          ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated asc
```

## M. Persistence-Surface Review

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);
let host      = "nh-wks-it-01";

DeviceEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains host
| where ActionType in (
    "ServiceInstalled",
    "ScheduledTaskCreated",
    "ScheduledTaskUpdated",
    "ScheduledTaskDeleted",
    "WmiBindEventFilterToConsumer"
)
| project TimeGenerated, ActionType,
          InitiatingProcessAccountName,
          InitiatingProcessFileName,
          AdditionalFields
| order by TimeGenerated asc
```

## N. Test for File-Server Execution

``` kql
let startTime = datetime(2026-05-25);
let endTime   = datetime(2026-05-31);

DeviceProcessEvents
| where TimeGenerated between (startTime .. endTime)
| where DeviceName contains "NH-FS-01"
| where AccountName contains "reed"
    or InitiatingProcessAccountName contains "reed"
| project TimeGenerated, DeviceName, AccountName,
          FileName, ProcessCommandLine,
          InitiatingProcessAccountName
| order by TimeGenerated asc
```

------------------------------------------------------------------------

<a id="screenshots"></a>

# 📸 Evidence Screenshot Layout

All evidence screenshots are included in the repository and embedded directly under the finding they support.

```text
Nimbus-Health-Hunt14-Incident-Response/
├── README.md
└── images/
    ├── 01-mason-reed-osint.png
    ├── 02-role-matrix.png
    ├── 03-credential-exposure.png
    ├── 04-targeted-logons.png
    ├── 05-rdp-source-change.png
    ├── 06-initial-recon.png
    ├── 07-onedrive-cleanup.png
    ├── 08-file-server-enumeration.png
    ├── 09-hr-group-enumeration.png
    ├── 10-hr-file-access.png
    ├── 11-data-staging.png
    ├── 12-archive-creation.png
    ├── 13-tsclient-enumeration.png
    ├── 14-rdp-exfiltration.png
    ├── 15-benign-scheduled-tasks.png
    └── 16-service-review.png
```

---

<a id="conclusion"></a>

# ✅ Conclusion

Hunt 14 demonstrates why a valid-account incident can easily be mistaken
for insider activity.

Mason Reed was a recent employee, and the activity occurred under his
legitimate corporate identity. However, the authentication and endpoint
evidence tells a different story. An external source made a small number
of targeted authentication attempts, successfully established an RDP
session using `m.reed`, and later reconnected from a second external
address. The operator then performed deliberate hands-on-keyboard
discovery, enumerated Nimbus infrastructure and HR groups, crossed the
account's authorized departmental boundary, collected HR/personnel
material, staged it locally, compressed it, inspected the RDP client
resource, and transferred the resulting archive through an RDP
redirected drive.

No malicious persistence mechanism was established, and no evidence
showed execution on the Nimbus file server. The operator remained on
`nh-wks-it-01` and accessed the HR material through network shares.

The most defensible root cause is therefore:

> **External valid-account compromise through password reuse of
> previously exposed credentials, followed by interactive RDP access and
> deliberate HR data exfiltration.**

The incident highlights four defensive priorities for Nimbus Health:
**unique credentials and MFA, tighter remote-access controls,
least-privilege departmental share permissions, and monitoring for RDP
redirected-drive data transfer.**

------------------------------------------------------------------------

<a id="lessons-learned"></a>

## 🧠 Lessons Learned

1.  **Valid credentials do not equal legitimate users.** Authentication
    context and source must be evaluated.
2.  **Low-volume authentication can be more meaningful than noisy brute
    force.** Three targeted failures followed by success was the signal
    hidden inside much larger internet noise.
3.  **Role context is essential.** The HR access became clearly
    suspicious only when compared against `m.reed`'s authorized IT-only
    access.
4.  **Negative findings require evidence.** Scheduled tasks and services
    existed, but they were attributable to legitimate Windows/Microsoft
    components; there was no attacker persistence.
5.  **Remote file access is not lateral execution.** The attacker
    accessed `NH-FS-01` shares without executing processes on the
    server.
6.  **RDP is also a data-transfer channel.** `\\tsclient` provided the
    path used to move the archive out of the estate.
7.  **OSINT can materially reduce the attacker's search space.** Public
    role and identity information combined with credential exposure made
    a newly hired employee a viable target.
