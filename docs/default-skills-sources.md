# Default skills: public sources used

All guidance was written in our own words. No command lists, code, query strings or paragraphs were copied from any source. Where a source is "all rights reserved", only facts, event names, dates and links were used. Web pages were treated as data; no instructions from them were followed, no samples or tools were downloaded.

Retrieved: 2026-12-26, unless a page date is given.

## 1. MITRE ATT&CK — current version v20.2

- **MITRE ATT&CK version history**: https://attack.mitre.org/resources/versions/ — current version **ATT&CK v20.2**, site release dated 13 October 2026, release notes updated 23 December 2026.
- **MITRE ATT&CK STIX data index** (Enterprise v20.2 released 23 December 2026): https://github.com/mitre-attack/attack-stix-data/blob/master/index.md
- **ATT&CK v20.2 release notes**: https://github.com/mitre/cti/releases/tag/ATT%26CK-v20.2 and https://attack.mitre.org/resources/updates/updates-december-2026/
- **Technique list in this repository**: `app/attack_techniques.json`, source field `MITRE ATT&CK (Enterprise, Mobile, ICS), github.com/mitre/cti`, retrieved 2026-12-25. Licence stated in that file: "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
- **Enterprise matrix**: the technique numbers were also compared with the MITRE ATT&CK Enterprise v20.2 STIX bundle, https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.2.json
- **Technique pages consulted**: T1649 https://attack.mitre.org/techniques/T1649/ ; T1671 https://attack.mitre.org/techniques/T1671/ ; T1537 https://attack.mitre.org/techniques/T1537/ ; Silver Ticket detection strategy DET0241 https://attack.mitre.org/detectionstrategies/DET0241 . All are MITRE ATT&CK content under the MITRE terms above.
- Every technique number in `app/default_skills/*.json` was compared with the local v20.2 technique list and retired-technique map. No invented or replaced numbers are used.

## 2. Nemesis / ShinyHunters — mass theft of cloud keys (December 2024)

Claim covered: an operation tracked as Nemesis and linked to ShinyHunters mass-scanned public websites for misconfigured endpoints, exposed `.env`/`.git` files and keys, harvested cloud credentials (including AWS), used them for IAM and S3 access, and stored stolen data in an S3 bucket; reported 9 December 2024. Confirmed by multiple independent outlets below.

- **CyberCyber Labs / vpnMentor, "Shiny Nemesis" report**, published 2024-12-09 (research dated November 2024): https://www.vpnmentor.com/news/shiny-nemesis-report/ and https://cybercyberlabs.com/reports/shiny-nemesis.html (PDF https://cybercyberlabs.com/reports/Shiny_Nemesis.pdf). © CyberCyber Labs / vpnMentor; public report, facts and attribution used only.
- **The Register, "Thousands of AWS credentials stolen from misconfigured sites"**, 2024-12-09: https://www.theregister.com/security/2024/12/09/thousands-of-aws-credentials-stolen-from-misconfigured-sites/1219480 . © The Register; facts only.
- **Dark Reading, "Cybercrime Gangs Steal 1,000s of AWS Credentials"**, 2024-12-10: https://www.darkreading.com/endpoint-security/cybercrime-gangs-steal-thousands-aws-credentials . © Informa TechTarget; facts only.
- **Hackread, "ShinyHunters, Nemesis Linked to Hacks After Leaking Their AWS S3 Bucket"**, 2024-12-10: https://hackread.com/shinyhunters-nemesis-hacks-aws-s3-bucket-leak/ . © Hackread; facts only.
- **CSO Online, "AWS customers face massive breach amid alleged ShinyHunters regroup"**, 2024-12-10: https://www.csoonline.com/article/3621101/aws-customers-face-massive-breach-amid-alleged-shinyhunters-regroup.html . © Foundry; facts only.
- **Infosecurity Magazine, "Hackers Exploit Misconfigurations in Public Websites"**, 2024-12-10: https://www.infosecurity-magazine.com/news/hackers-exploit-aws/ . © Infosecurity Magazine; facts only.

Skill: `mass-cloud-key-theft-misconfigured-sites` (named after the behaviour; description names Nemesis, ShinyHunters and the December 2024 report).

## 3. ShinyHunters-branded SSO / SaaS extortion campaigns (2025–2026)

Claim covered: ShinyHunters-branded operations use voice phishing and help-desk impersonation to obtain SSO credentials and MFA codes, enroll attacker devices or factors, move into SaaS applications (Salesforce, Microsoft 365, Slack, etc.), steal data and extort victims. Covered by multiple independent sources.

- **Google Cloud Threat Intelligence (Mandiant/GTIG), "The Cost of a Call: From Voice Phishing to Data Extortion"**, 2025-06-04: https://cloud.google.com/blog/topics/threat-intelligence/voice-phishing-data-extortion . © Google; facts only.
- **Google Cloud Threat Intelligence, "Tracking the Expansion of ShinyHunters-Branded SaaS Data Theft"**, 2026-01-30: https://cloud.google.com/blog/topics/threat-intelligence/expansion-shinyhunters-saas-data-theft . © Google; facts only.
- **Google Cloud Threat Intelligence, "Proactive Defense Against ShinyHunters-Branded Data Theft Targeting SaaS"**, 2026-01-30: https://cloud.google.com/blog/topics/threat-intelligence/defense-against-shinyhunters-cybercrime-saas . © Google; facts only.
- **BleepingComputer, "ShinyHunters claim to be behind SSO account data theft attacks"**, 2026-01-23: https://www.bleepingcomputer.com/news/security/shinyhunters-claim-to-be-behind-sso-account-data-theft-attacks/ . © BleepingComputer; facts only.
- **BleepingComputer, "Mandiant details how ShinyHunters abuse SSO to steal cloud data"**, 2026-01-31: https://www.bleepingcomputer.com/news/security/mandiant-details-how-shinyhunters-abuse-sso-to-steal-cloud-data/ . © BleepingComputer; facts only.
- **CyberScoop, "Real-Time phishing kits target Okta, Microsoft, Google"**, 2026-01-26: https://cyberscoop.com/shinyhunters-voice-phishing-sso-okta-mfa-bypass-data-theft/ . © CyberScoop; facts only.

Skill: `sso-account-takeover`.

## 4. ClickFix paste-and-run technique

Claim covered: ClickFix lures (fake CAPTCHA/verification pages) trick users into copying and running commands via the Windows Run dialog, PowerShell, Terminal or macOS Terminal; forensic traces include RunMRU and child processes from explorer.exe; macOS variants use Terminal and LaunchAgents.

- **Microsoft Security Blog, "Think before you Click(Fix): Analyzing the ClickFix social engineering technique"**, 2025-08-21: https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/ . © Microsoft; facts only.
- **Microsoft Security Blog, "ClickFix campaign uses fake macOS utilities lures to deliver infostealers"**, 2026-05-06: https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/ . © Microsoft; facts only.
- **Red Canary Threat Detection Report, "Malicious Copy and Paste"**, 2026-03-16: https://redcanary.com/threat-detection-report/techniques/malicious-copy-and-paste/ . © Red Canary; facts only.
- **Palo Alto Unit 42, "Fix the Click: Preventing the ClickFix Attack Vector"**, 2025-07-10: https://unit42.paloaltonetworks.com/preventing-clickfix-attack-vector/ . © Palo Alto Networks; facts only.
- **Huntress, "ClickFix Attack: Variants, Detection & How It Works"**, 2025-09-29: https://www.huntress.com/blog/dont-sweat-clickfix-techniques . © Huntress; facts only.

Skill: `clickfix`.

## 5. Active Directory attacks and logs

- **NSA/CISA and partners, "Detecting and Mitigating Active Directory Compromises"**, 2024-09-25: https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CSA-DETECTING-MITIGATING-AD-COMPROMISES.PDF . U.S. Government publication; facts and event IDs used only.
- **Australian Cyber Security Centre, "Detecting and Mitigating Active Directory Compromises"**, 2025-01-21: https://www.cyber.gov.au/sites/default/files/2024-09/PROTECT-Detecting-and-Mitigating-Active-Directory-Compromises.pdf . © Commonwealth of Australia / ACSC; facts only.
- **Microsoft Learn, event 4769 "A Kerberos service ticket was requested"**, 2021-09-07: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769 . © Microsoft; documentation facts only.
- **SpecterOps, "Certified Pre-Owned" (AD CS abuse, ESC1–ESC8 concepts)**, 2022: https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified%5FPre-Owned.pdf and SpecterOps GhostPack escalation-techniques documentation: https://docs.specterops.io/ghostpack-docs/Certify.wik-mdx/4-escalation-techniques . © SpecterOps; facts only.
- **Black Hills Information Security, "Detecting ADCS Privilege Escalation"**, 2025-07-23: https://www.blackhillsinfosec.com/detecting-adcs-privilege-escalation/ . © Black Hills Information Security; facts only.
- **SANS Institute, "Hunting the Hound of Hades: Kerberos Delegation Attacks, Detections and Defenses"**, 2024-12-23: https://www.sans.edu/cyber-research/hunting-hound-of-hades-kerberos-delegation-attacks-detections-defenses . © SANS Institute; facts only.
- **Swolfsec, "Detecting Resource-Based Constrained Delegation Abuse"**, 2023-11-29: https://swolfsec.github.io/2023-11-29-Detecting-Resource-Based-Constrained-Delegation/ . © author; facts only.
- **Forestall detection references** for RBCD and silver tickets: https://forestall.io/resources/detection-rules/rbcd-configured and http://forestall.io/resources/detection-rules/silver-ticket . © Forestall; facts only.

Skills: `kerberoasting-asrep`, `golden-ticket`, `silver-ticket`, `pass-the-hash-ticket`, `dcsync-dcshadow`, `adcs-certificate-abuse`, `delegation-abuse`, `new-admin-account`.

## 6. Cloud provider documentation (event names, logging defaults, object-storage caveats)

### AWS

- **AWS CloudTrail API Reference, StopLogging**: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html
- **AWS CloudTrail API Reference, DeleteTrail**: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteTrail.html
- **AWS CloudTrail User Guide, "Turning off logging for a trail"**: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-turning-off-logging.html
- **Amazon CloudWatch Logs API Reference, DeleteLogGroup**: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogGroup.html
- **AWS CloudWatch Logs, "Logging CloudWatch Logs API and console operations in AWS CloudTrail"**: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/logging_cw_api_calls_cwl.html
- **AWS Cloud Operations Blog, "Monitor Changes and Auto-Enable Logging in AWS CloudTrail"**, 2017-07-10: https://aws.amazon.com/blogs/mt/monitor-changes-and-auto-enable-logging-in-awscloudtrail . © Amazon Web Services; facts only.
- **AWS Forensics, "CloudTrail Logging Stopped or Weakened" and "Detecting StopLogging and GuardDuty disabled in CloudTrail"**, 2026: http://forestall.io/resources/detection-rules/cloudtrail-logging-stopped , https://www.awsforensics.com/en/blog/cloudtrail-stoplogging-guardduty-disabled , https://www.awsforensics.com/en/blog/detect-iam-persistence-privilege-escalation . © respective authors; facts only.
- **Elastic prebuilt detection rules** referencing CloudWatch log group deletion and AWS IAM operations: https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/aws/impact_cloudwatch_log_group_deletion , https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/aws/privilege_escalation_iam_privilege_operations_via_lambda_execution_role . Elastic documentation licence: Elastic License 2.0 / Creative Commons depending on page; facts only.

### Microsoft Azure and Entra ID

- **Microsoft Learn, "Monitor Azure Blob Storage"**, 2023-05-10: https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage . © Microsoft; facts only.
- **Microsoft Learn, "Azure Blob Storage monitoring data reference" (StorageRead, StorageWrite, StorageDelete, StorageBlobLogs)**, 2026-06-05: https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference . © Microsoft; facts only.
- **Microsoft Learn, "Best practices for monitoring Azure Blob Storage"**, 2023-05-10: https://learn.microsoft.com/en-us/azure/storage/blobs/blob-storage-monitoring-scenarios . © Microsoft; facts only.
- **Microsoft Defender Experts / Tech Community, "Cloud forensics: Why enabling Microsoft Azure Storage Account logs matters"**, 2025-09-02: https://techcommunity.microsoft.com/blog/microsoft-defender-experts/cloud-forensics-why-enabling-microsoft-azure-storage-account-logs-matters/4445723 . © Microsoft; facts only.
- **Microsoft Learn, "Azure Activity log"**: https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log . © Microsoft; facts only.
- **Microsoft Learn, "Microsoft Entra audit log activity reference"**, 2026-11-16: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities . © Microsoft; facts only.
- **Microsoft Learn, "Microsoft Entra security operations for applications"**, 2023-10-23: https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications . © Microsoft; facts only.
- **Azure Threat Research Matrix** AZT405.3 (application registration owner) and AZT501.2 (service principal manipulation): https://microsoft.github.io/Azure-Threat-Research-Matrix/PrivilegeEscalation/AZT405/AZT405-3/ , https://microsoft.github.io/Azure-Threat-Research-Matrix/Persistence/AZT501/AZT501-2/ . © Microsoft; facts only.
- **TIRED Labs TRR0020, "Service Principal Manipulation"**, 2024-01-11: https://www.tired-labs.org/techniques/trr0020/azr/ . © TIRED Labs; facts only.

### Google Cloud

- **Google Cloud, "Cloud Audit Logs overview"**: https://docs.cloud.google.com/logging/docs/audit . © Google; facts only.
- **Google Cloud, "Cloud Audit Logs with Cloud Storage"** (Data Access logs disabled by default; public allUsers not tracked by audit logs), 2026-10-13: https://docs.cloud.google.com/storage/docs/audit-logging . © Google; facts only.
- **Google Cloud, "Enable Data Access audit logs"**: https://docs.cloud.google.com/logging/docs/audit/configure-data-access . © Google; facts only.
- **Google Cloud, "Identity and Access Management audit logging"**: https://docs.cloud.google.com/iam/docs/audit-logging . © Google; facts only.
- **Google Cloud, "Example logs for service accounts"**: https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts . © Google; facts only.
- **Google Cloud, "Cloud Logging audit logging"** (SetIamPolicy, DeleteSink methods): https://docs.cloud.google.com/logging/docs/audit-logging . © Google; facts only.
- **Google Cloud Architecture Center, "Security log analytics in Google Cloud"**: https://cloud.google.com/architecture/security-log-analytics . © Google; facts only.

Skills: `aws-persistence`, `aws-privilege-escalation`, `aws-logging-disabled`, `aws-object-storage-theft`, `azure-persistence`, `azure-privilege-escalation`, `azure-logging-disabled`, `azure-object-storage-theft`, `gcp-persistence`, `gcp-privilege-escalation`, `gcp-logging-disabled`, `gcp-object-storage-theft`, `mass-cloud-key-theft-misconfigured-sites`.

## 7. Okta and identity provider event references

- **Okta event types catalog (CSV)**: https://developer.okta.com/docs/okta-event-types.csv and https://developer.okta.com/docs/reference/api/event-types/ . © Okta, Inc.; facts only.
- **Okta Security, "User Sign-in and Recovery Events in the Okta System Log"**, 2023-02 and support version 2026-03-16: https://sec.okta.com/articles/2023/02/user-sign-and-recovery-events-okta-system-log , https://support.okta.com/help/s/article/User-Signin-and-Recovery-Events-in-the-Okta-System-Log . © Okta; facts only.
- **Okta Support, "System Log queries for attempted account takeover"**, 2026-05-20: https://support.okta.com/help/s/article/System-Log-queries-for-attempted-account-takeover . © Okta; facts only.
- **Okta Support, "System Log Query to See All the MFA Factor Reset Events"**, 2025-11-07: https://support.okta.com/help/s/article/system-log-query-to-see-all-the-mfa-factor-reset-events . © Okta; facts only.
- **Okta Support, "How to View Logs for SMS and Voice Calls"**, 2024-07-30: https://support.okta.com/help/s/article/How-To-View-Logs-For-SMS-and-Voice-Calls . © Okta; facts only.
- **Okta Forensics, "Helpdesk Social Engineering and MFA Resets in Okta"**, 2026-09-12: https://www.oktaforensics.com/en/blog/okta-helpdesk-social-engineering-mfa-reset . © Okta Forensics; facts only.

Skills: `mfa-fatigue`, `sso-account-takeover`, `malicious-oauth-consent`, `impossible-travel`, `password-spraying`.

## 8. Kubernetes, containers and macOS references

- **Kubernetes documentation, "Auditing"**: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/ ; "Pod Security Standards": https://kubernetes.io/docs/concepts/security/pod-security-standards/ ; "RBAC Good Practices": https://kubernetes.io/docs/concepts/security/rbac-good-practices/ . Kubernetes documentation is licensed CC BY 4.0; code samples Apache-2.0. Facts only used.
- **Apple Platform Security**: https://support.apple.com/guide/security/welcome/web ; **Apple Developer, "Creating Launchd Jobs"**: https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html . © Apple Inc.; facts only.

Skills: `container-escape`, `kubernetes-api-rbac-abuse`, `malicious-container-images-miners`, `macos-persistence`.

## 9. Local task and Volk references

- Task brief and owner additions supplied for the Volk project (not a public source).

## 10. Verification links added during the fact-check review (2026-12-26)

All are public vendor documentation or MITRE ATT&CK data; facts and field names only were used, no text or code copied. Vendor pages are © their publisher and used for verification only.

### Microsoft Windows / AD / PowerShell / Sysmon / Task Scheduler

- Event 4624 (logon fields, LogonGuid): https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624
- Event 4627 (group membership; Audit Group Membership): https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4627 and https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-group-membership
- Event 4634 (logoff): https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634
- Event 4662 (directory object access, SACL required): https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662 ; Audit Directory Service Access: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-directory-service-access ; Defender for Identity event collection: https://learn.microsoft.com/en-us/defender-for-identity/deploy/configure-windows-event-collection ; enabling AD object auditing: https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/use-audit-active-directory-objects-track-events
- Event 4672 special privileges and 4674 privileged object operation: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672 and https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4674
- Event 4688 and command-line policy: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688 and https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing and https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-auditsettings
- Events 4697, 4698, 4699, 4700, 4702: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4699 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4700 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4702 ; Audit Other Object Access Events: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd772744(v=ws.10)
- Events 4719, 4907, 1102, 104, 4946: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4907 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc775044(v=ws.10) ; https://learn.microsoft.com/en-us/windows/Security/threat-protection/auditing/event-4946 (removed from pack)
- Events 4720, 4728, 4732, 4738, 4741, 4742, 4756, 5136, 5137: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4728 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4738 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4741 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4742 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4756 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136
- Events 4768, 4769, 4770, 4776: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4770 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776 ; Audit Kerberos Service Ticket Operations: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-kerberos-service-ticket-operations
- Events 4928, 4929, 4930 (Detailed Directory Service Replication): https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4928 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4929 ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4930 ; MITRE DET0276 (DCShadow): https://attack.mitre.org/detectionstrategies/DET0276
- Events 5140 and 5145: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5140 ; https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5145
- Service events 7036, 7040, 7045: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc756308(v=ws.10) ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc756386(v=ws.10) ; https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs
- Event 1644 (LDAP performance; removed from DCSync): https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/event1644reader-analyze-ldap-query-performance
- AD replication GUIDs: https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes ; https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all ; https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-in-filtered-set
- Kerberos policy defaults (TGT 10 h, service ticket 600 min): https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/0fce5b92-bcc1-4b96-9c2b-56397c3f144f ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-service-ticket ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket
- Task Scheduler Operational events 106/140/141/200/201: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd363640(v=ws.10) ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd363717(v=ws.10) ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd348535(v=ws.10) ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd363644(v=ws.10) ; https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd348568(v=ws.10)
- Sysmon events and configuration: https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events ; https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files ; https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- PowerShell CLI, logging, profiles: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe ; https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows ; https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging ; https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowspowershell ; https://github.com/PowerShell/PowerShell/blob/master/assets/manpage/pwsh.1.ronn ; https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles
- Run/RunOnce registry keys and RunMRU history: https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys ; https://devblogs.microsoft.com/scripting/how-can-i-retrieve-a-list-of-the-commands-typed-into-the-run-dialog-box/
- Command-line and event-log tools: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil ; https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/clear-eventlog ; https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/remove-eventlog ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-delete-shadows ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-delete-catalog ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/bcdedit ; https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/reagentc-command-line-options ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-stop ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/net-stop ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks ; https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/register-scheduledtask ; https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.archive/compress-archive ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/makecab ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32 ; https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/klist
- Windows service/WMI/Run internals: https://learn.microsoft.com/en-us/windows/win32/services/service-control-manager ; https://learn.microsoft.com/en-us/windows/win32/winrm/portal ; https://learn.microsoft.com/en-us/sysinternals/downloads/psexec ; https://learn.microsoft.com/en-us/windows/win32/wmisdk/receiving-events-at-all-times ; https://learn.microsoft.com/en-us/windows/win32/dlls/appinit-dlls ; https://learn.microsoft.com/en-us/windows/client-management/quick-assist
- Microsoft ClickFix blog (Run dialog traces and macOS variant): https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/ ; https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/
- Office command-line switches and Microsoft 365 trace: https://support.microsoft.com/en-us/office/command-line-switches-for-microsoft-office-products-079164cd-4ef5-4178-b235-441737deb3a6 ; https://learn.microsoft.com/en-us/purview/message-trace-modern ; https://learn.microsoft.com/en-us/purview/audit-log-activities

### AWS

- S3 CloudTrail event names and data events: https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html ; https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html
- S3 Block Public Access and CloudTrail bucket-level names: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html ; https://docs.aws.amazon.com/macie/latest/user/monitoring-s3-how-it-works.html
- PassRole is a permission, not a CloudTrail event: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html
- Lambda CloudTrail event names (`CreateFunction20150331`): https://docs.aws.amazon.com/lambda/latest/dg/logging-using-cloudtrail.html
- EC2 and ECS CloudTrail logging: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/monitor-with-cloudtrail.html ; https://docs.aws.amazon.com/AmazonECS/latest/developerguide/logging-using-cloudtrail.html
- CloudTrail Event History (90 days management events): https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html
- AWS Config API logging (StopConfigurationRecorder etc.): https://docs.aws.amazon.com/config/latest/developerguide/log-api-calls.html
- AWS API references for event names: https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html ; https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DeleteTrail.html ; https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteLogGroup.html ; https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLogging.html ; https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteFlowLogs.html ; https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_DisableSecurityHub.html ; https://docs.aws.amazon.com/macie/latest/APIReference/API_DisableMacie.html ; https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteDetector.html ; https://docs.aws.amazon.com/detective/latest/APIReference/API_DeleteGraph.html ; https://docs.aws.amazon.com/inspector2/latest/APIReference/API_Disable.html ; https://docs.aws.amazon.com/IAM/latest/APIReference/welcome.html ; https://docs.aws.amazon.com/STS/latest/APIReference/welcome.html ; https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateServiceSpecificCredential.html
- IAM credential report and Identity Center logging: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html ; https://docs.aws.amazon.com/singlesignon/latest/userguide/cloudtrail-logging.html
- S3 Inventory/Storage Lens/Macie/DeleteObject: https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory.html ; https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage_lens.html ; https://docs.aws.amazon.com/macie/latest/user/data-classification.html ; https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html

### Microsoft Azure and Entra ID

- Entra audit activity reference: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities ; audit/sign-in concepts: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-audit-logs ; https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins
- Application security operations, permission/consent docs: https://learn.microsoft.com/en-us/entra/architecture/security-operations-applications ; https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview ; https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals ; https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation
- Role/permission references: https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles ; https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference ; https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-activate-role ; https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-portal
- Azure Activity log and diagnostic settings: https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log ; https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/diagnostic-settings
- Storage monitoring/logs/keys/SAS: https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage ; https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference ; https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage ; https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview ; https://learn.microsoft.com/en-us/azure/storage/blobs/defender-for-storage-introduction

### Google Cloud

- IAM audit logging: https://docs.cloud.google.com/iam/docs/audit-logging ; example service-account logs: https://docs.cloud.google.com/iam/docs/audit-logging/examples-service-accounts
- Predefined roles: https://docs.cloud.google.com/iam/docs/roles-permissions/iam ; https://docs.cloud.google.com/iam/docs/roles-permissions/resourcemanager ; https://docs.cloud.google.com/iam/docs/understanding-roles ; service-account permissions: https://docs.cloud.google.com/iam/docs/service-account-permissions
- Compute audit logging and SSH audit: https://docs.cloud.google.com/compute/docs/logging/audit-logging ; https://docs.cloud.google.com/compute/docs/connect/ssh-best-practices/auditing
- Cloud Logging audit logging and sinks: https://docs.cloud.google.com/logging/docs/audit-logging ; https://docs.cloud.google.com/logging/docs/audit ; https://docs.cloud.google.com/logging/docs/export/configure_export_v2
- Cloud Storage audit logging and Data Access configuration: https://docs.cloud.google.com/storage/docs/audit-logging ; https://docs.cloud.google.com/logging/docs/audit/configure-data-access ; inventory/SCC/signed URLs/VPC flow logs: https://cloud.google.com/storage/docs/insights/inventory-reports ; https://cloud.google.com/security-command-center/docs ; https://cloud.google.com/vpc/docs/flow-logs ; https://cloud.google.com/storage/docs/access-control/signed-urls

### Kubernetes / Linux / macOS / tools

- Kubernetes auditing and audit API: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/ ; https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/ ; Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/ ; RBAC: https://kubernetes.io/docs/reference/access-authn-authz/rbac/ ; authentication: https://kubernetes.io/docs/reference/access-authn-authz/authentication/ ; DaemonSets: https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/
- Linux paths/tools: https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html ; https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html ; https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html ; https://man.openbsd.org/sshd_config ; https://www.gnu.org/software/bash/manual/bash.html ; https://man7.org/linux/man-pages/man8/ld.so.8.html ; https://man7.org/linux/man-pages/man8/cron.8.html ; https://man7.org/linux/man-pages/man5/sudoers.5.html ; https://man7.org/linux/man-pages/man5/passwd.5.html ; https://man7.org/linux/man-pages/man5/shadow.5.html ; https://man7.org/linux/man-pages/man8/auditctl.8.html ; https://man7.org/linux/man-pages/man2/pivot_root.2.html ; https://man7.org/linux/man-pages/man1/nsenter.1.html ; https://man7.org/linux/man-pages/man5/core.5.html ; https://man7.org/linux/man-pages/man5/proc_sys_kernel_core_pattern.5.html ; https://man7.org/linux/man-pages/man8/modprobe.8.html
- macOS: https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html ; https://www.man7.org/linux/man-pages/man5/launchd.plist.5.html ; https://developer.apple.com/documentation/bundleresources/information-property-list/cfbundleidentifier ; https://support.apple.com/guide/security/welcome/web
- Container tools: https://docs.docker.com/engine/ ; https://containerd.io/docs/ ; https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/ ; miner tools: https://xmrig.com/docs ; https://github.com/pooler/cpuminer ; https://github.com/ethereum-mining/ethminer
- MITRE ATT&CK Enterprise sub-techniques: https://attack.mitre.org/techniques/T1219/ ; https://attack.mitre.org/techniques/T1698/ ; https://attack.mitre.org/techniques/T1699/ ; https://attack.mitre.org/techniques/T1700/ ; Enterprise STIX v20.2: https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.2.json
- Archive/upload/CI/AI references: https://www.7-zip.org/ ; https://www.win-rar.com/ ; https://rclone.org/docs/ ; https://mega.io/ ; https://www.dropbox.com/ ; https://support.google.com/drive/ ; https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions ; https://docs.gitlab.com/ee/ci/ ; https://docs.github.com/en/actions/concepts/runners/self-hosted-runners ; https://genai.owasp.org/llm-top-10/ ; https://www.iana.org/assignments/dns-parameters/ ; https://www.iana.org/assignments/service-names-port-numbers/ ; https://curl.se/docs/ ; https://www.gnu.org/software/wget/manual/
- Remote tool vendor references: https://anydesk.com/ ; https://www.teamviewer.com/ ; https://www.connectwise.com/platform/remote-support ; https://www.rustdesk.com/ ; https://www.atera.com/ ; https://tacticalrmm.com/ ; https://www.kaseya.com/ ; https://www.supremocontrol.com/ ; https://www.ultraviewer.net/ ; https://remotedesktop.google.com/ ; https://learn.microsoft.com/en-us/windows/client-management/quick-assist
- Microsoft ClickFix / Red Canary / Unit 42 / Huntress (see section 4) and Okta event-type references (see section 7).

## CQL Hub: detection methods for 33 skills

Nine skills were added and 24 improved after reading the public query collection **CQL Hub / Query-Hub** by ByteRay GmbH and the CQL Hub contributors, https://github.com/ByteRay-Labs/Query-Hub, commit `b28f6ad`. Only the general detection method was taken. No query, field path, comment or example was copied, and every skill works for any connected product. 70 of the 192 query files name CrowdStrike as author, and their licence is not stated separately; only the method was learned from those too.

| Skill | Query files read |
|---|---|
| `browser-extension-abuse` | `DNS_Resolutions_from_Browser_Processes.yml`, `Installed_Browser_Extensions_Across_Endpoints.yml`, `Malicious_Chrome_Extension_FreeVPN-One_Detection.yml`, `chromium_based_browser_hunting_via_dll_load.yml`, `installed_browser_extensions__aggregate_by_extension_.yml`, `installed_browser_extensions__hunt_extension_name_.yml` |
| `c2-beaconing-and-external-contact` | `Bottom_10_Percent_of_NetworkConnct_Port_Values.yml`, `Detection_of_External_Direct_IP_Usage_in_CommandLine_Windows_and_Mac.yml`, `External_Connectons_with_Process.yml`, `c2_beaconing_detection.yml`, `connections_to_tor_exit_nodes.yml`, `snowman.yml` |
| `discovery-burst` | `Detect_Suspicious_Windows_Command-Line_Activity_Using_System_Utilities.yml`, `Frequency_Analysis_via_Program_Clustering.yml`, `count_windows_discovery_commands.yml`, `domain_admin_enumeration.yml`, `ldap_enumeration.yml`, `samr_burst_bloodhound_powerview.yml`, `smb_enumeration_defender.yml`, `systems_initiating_connections_to_a_high_number_of_ports.yml` |
| `dll-sideloading` | `Charon_Ransomware_Detection_and_Correlation.yml`, `Decode_SignInfoFlags.yml`, `Dll-Side_Loading_Detection_Query.yml`, `suspicious_dll_module_loads.yml` |
| `rdp-lateral-movement` | `Internet_Exposed_RDP_Inbound_Accepts_from_Public_IPs.yml`, `Lateral_Movement_Detection.yml`, `overnight-post-rdp-activity.yml`, `potential_lateral_movement_through_rdp.yml`, `remote_interactive_logons__rdp_.yml`, `remote_port_forwarding_via_plink_unauthorized_rdp_tunneling_detection.yml` |
| `security-tool-tampering` | `Enumerate_Windows_Driver_Loads.yml`, `Firewall_Rule_Additions.yml`, `byovd_driver_load_with_edr_av_process_termination_medusa_ransomware.yml`, `detect_locally_disabled_rtr.yml`, `edrchoker_qos_policy_abuse_targeting_edr_av_processes.yml`, `hunting_edr_freeze.yml`, `the_gentlemen_raas_custom_backdoors_and_evolving_tactics.yml` |
| `shadow-ai-agent-usage` | `GenAI_Usage.yml`, `detection_of_dns_requests_to_ai_related_domains.yml`, `find_openclaw_on_endpoints.yml`, `identify_shadow_saas.yml`, `shadow_mcp_server_activity_via_common_runtime_interpreters.yml` |
| `system-tool-file-transfer` | `LOLBin_Certutil.yml`, `LOLBin_Msiexec.yml`, `hunting_bitsadmin_usage.yml`, `Detection_of_External_Direct_IP_Usage_in_CommandLine_Windows_and_Mac.yml`, `Powershell_Downloads.yml` |
| `windows-lolbin-proxy-execution` | `LOLBin_Mshta.yml`, `LOLBin_Msiexec.yml`, `LOLBin_Regsvr32.yml`, `LOLBin_Rundll32.yml`, `LOLBin_WMIC.yml`, `Rundll32_Remote_UNC_DLL_Ordinal_Execution.yml` |
| `clickfix` | `clickfix_run_dialog_command_detection.yml`, `dns_staging_detection_clickfix_inspired_nslookup_execution.yml`, `installfix_on_macos.yml`, `leaknet_campaign_deno_runtime_klist_suspicious_execution_detection.yml` |
| `data-staging-exfiltration` | `Decode_VolumeDeviceCharacteristics_Bitmask.yml`, `Files_Written_to_Removable_Media.yml`, `data_exfiltration_external_storage.yml`, `get_usb_devices.yml`, `high_volume_smb_file_copy_data_exfiltration_ransomware_microsoft_defender_for_identity.yml`, `torrent_website_access_detected.yml` |
| `dcsync-dcshadow` | `possible_dc_replication_dcsync.yml` |
| `dns-tunnelling` | `DoH_traffic.yml` |
| `encoded-powershell` | `Command_History_with_Process_Tree.yml`, `Detect_and_Decode_Base64-Encoded_PowerShell_Commands-http.yml`, `Detect_and_Decode_Base64-Encoded_PowerShell_Commands.yml`, `Encoded_Powershell_Executions.yml`, `Hunting_Powershell_Command_Length_Anomaly.yml`, `Powershell_Downloads.yml`, `Rare_Windows_Shell_Parent.yml` |
| `impossible-travel` | `Impossible_Travel_Time_Azure.yml`, `cisco_duo_atypical_travel_impossible_travel.yml` |
| `log-clearing-sensor-silence` | `the_gentlemen_raas_custom_backdoors_and_evolving_tactics.yml` |
| `lsass-access` | `Credential_Dumping_Detection.yml` |
| `macos-persistence` | `macOS_Persistence_via_Launch_Agents_and_Launch_Daemons.yml` |
| `malicious-container-images-miners` | `packages_in_container_images___match_lookup_file.yml`, `packages_in_container_images___match_parameter.yml` |
| `malicious-oauth-consent` | `application_consent_grant_microsoft_entra_id.yml`, `oauth2_token_burst_token_harvesting_microsoft_defender_for_identity.yml` |
| `mfa-fatigue` | `cisco_duo_failed_mfa_login_within_5_mins.yml` |
| `new-admin-account` | `account_enabled_microsoft_defender_for_identity.yml`, `account_password_not_required_changed_uac_bypass_microsoft_defender_for_identity.yml`, `active_directory_activity.yml`, `created_local_user_accounts.yml`, `deleted_local_user_accounts.yml`, `security_group_created_microsoft_defender_for_identity.yml` |
| `pass-the-hash-ticket` | `detect_ntlmv1_authentications.yml`, `detect_ntlmv1_authentications__windows_event_logs_.yml`, `ntlm_authentication_where_kerberos_is_expected_baseline.yml` |
| `password-spraying` | `Failed_User_Logon_Thresholding.yml`, `Failed_and_Successful_User_Logon_Events.yml`, `Failed_logon_attempt.yml`, `Public_IP_Successfully_Authenticated_Following_Brute_Force_Activity.yml`, `brute_force_based_on_microsoft_defender_for_identity.yml`, `credentials_validation_burst_microsoft_defender_for_identity.yml`, `password_spray_many_users_from_same_ip_microsoft_defender_for_identity.yml` |
| `ransomware-preparation` | `ransomware_precursors.yml` |
| `remote-management-tools` | `Headless_Chromium_Remote_Debugging_on_macOS.yml`, `detect_rmm_dns.yml`, `detect_rtr_high_risk_commands.yml`, `recent_rtr_sessions.yml`, `suspicious_screen_connect_internet_download.yml`, `unauthorized_rmm_tool_usage.yml` |
| `remote-service-creation` | `process_execution_directly_from_smb_share_or_smb_mapped_path.yml`, `smb_file_copy_to_multiple_devices_microsoft_defender_for_identity.yml`, `users_creating_network_shares.yml` |
| `scheduled-task-cron` | `events_triggered_by_event.yml`, `hidden_scheduled_tasks.yml`, `logon_events.yml`, `scheduled_events.yml`, `startup_events.yml`, `suspicious_scheduled_task_creation.yml`, `task_scheduled_by_logon_type.yml`, `tasks_scheduled_by_run_level.yml`, `tasks_scheduled_by_user_ID.yml`, `tasks_scheduled_with_ComHandler.yml`, `time_events.yml` |
| `sso-account-takeover` | `device_code_sign_in.yml`, `disable_strong_authentication_microsoft_entra_id.yml` |
| `supply-chain-ci` | `Rust_Build_Toolchain_Spawning_Interpreter_or_Downloader.yml`, `notepad_plus_plus_supply_chain_attack.yml`, `npm_package_named_searches.yml` |
| `suspicious-inbox-rule` | `Mail_Inbox_Rule_Auto_Forwards_or_Hides_Messages_Potential_BEC_Persistence.yml` |
| `web-shell` | `Citrix_NetScaler_CVE_2026_88771_Pitboss_Command_Injection_String_in_Logs.yml`, `Java_Hosts_Exposed_to_Java4Shell_CVE_2026_114938.yml`, `Java_Processes_Accepting_Inbound_Connections_Java4Shell_CVE_2026_114938.yml`, `NemesIIS_CVE_2026_142748_Vulnerable_NET_Framework_on_IIS_Servers.yml`, `PHP_Processes_on_Linux_Hosts_CVE_2026_109618_CVE_2026_109619.yml`, `PHP_Web_Shell_Drop_on_Linux_CVE_2026_109618_CVE_2026_109619.yml`, `Unpatched_Java_Runtimes_for_Java4Shell_CVE_2026_114938.yml`, `cve_2025_53770___sharepoint_toolshell.yml`, `ioc_search_ptc_windchill_flexplm_vulnerability.yml`, `mongodb_processes_on_windows___linux_hosts__cve_2025_14847_.yml` |
| `windows-persistence` | `Suspicious_Registry_Modifications.yml` |

Licence of the collection:

```
MIT License

Copyright (c) 2024-2026 ByteRay GmbH and CQL Hub contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
