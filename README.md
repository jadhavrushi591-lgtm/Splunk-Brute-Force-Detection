# Windows Brute Force Detection & Investigation Using Splunk SIEM

## Project Overview

This hands-on SOC Analyst L1 project demonstrates Windows security monitoring, brute force detection, automated alerting, and incident investigation using Splunk Enterprise.

## Project Objectives

- Collect Windows Security logs using Splunk Universal Forwarder.
- Detect failed network authentication attempts.
- Develop SPL-based detection rules.
- Configure automated security alerts.
- Perform security event investigation.
- Document incident findings and remediation.

## Tools and Technologies

| Tool | Purpose |
|---|---|
| Splunk Enterprise | SIEM and log analysis |
| Universal Forwarder | Windows log collection |
| Kali Linux | Authentication simulation |
| Windows | Target system |
| Ubuntu | Splunk server |
| VMware | Virtual lab environment |
| SPL | Detection and investigation |

## Lab Architecture

```mermaid
flowchart LR
    A[Kali Linux] -->|SMB Authentication| B[Windows]
    B --> C[Universal Forwarder]
    C -->|TCP 9997| D[Splunk Enterprise]
    D --> E[Detection and Alerting]
    E --> F[SOC Investigation]
```

## Windows Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful login |
| 4625 | Failed login |
| 4740 | Account lockout |
| 4776 | NTLM credential validation |

## Brute Force Detection Rule

```spl
index=windows_events EventCode=4625 Logon_Type=3
| bin _time span=5m
| stats count as failed_attempts by _time Source_Network_Address
| where failed_attempts >= 5
```

This detection rule identifies five or more failed network
authentication attempts from a single source IP within
a fixed five-minute time bucket.

## Automated Alert Configuration

- Alert Name: Windows Brute Force Detection
- Alert Type: Scheduled
- Execution Frequency: Every 5 minutes
- Cron Expression: */5 * * * *
- Trigger Condition: Number of results greater than zero
- Alert Retention: 24 hours

## Security Event Investigation

| Field | Observed Value |
|---|---|
| Event ID | 4625 |
| Source IP | 192.168.95.131 |
| Target Account | SOC_Test |
| Logon Type | 3 |
| Status | 0xC000006D |
| Sub Status | 0xC000006A |
| Failure Reason | Incorrect password |

## Investigation Results

- Successfully collected Windows Security logs.
- Verified a real failed network authentication event.
- Validated detection logic using five synthetic events.
- Verified three automatically triggered test alerts.
- No successful network login from the investigated
  source IP was observed in the searched logs.

Full detection validation against repeated real
authentication failures remains pending.

## MITRE ATT&CK Mapping

- Technique: T1110 - Brute Force
- Tactic: Credential Access
- Reference: https://attack.mitre.org/techniques/T1110/

## Remediation Recommendations

- Monitor repeated authentication failures.
- Implement appropriate account lockout policies.
- Enable multi-factor authentication where supported.
- Investigate suspicious successful logins.
- Escalate confirmed malicious activity to SOC L2.

## Skills Demonstrated

- SIEM Monitoring
- Splunk SPL
- Windows Event Log Analysis
- Security Alert Configuration
- Log Correlation
- Incident Investigation
- Network Troubleshooting
- MITRE ATT&CK Mapping
- Incident Reporting

## Conclusion

This project demonstrates practical SOC Analyst L1 skills
in security monitoring, detection engineering, automated
alert validation, and incident investigation.

All activities were performed in an authorized personal
cybersecurity lab for educational purposes.

## Author

Rushikesh Jadhav

Aspiring SOC Analyst | Cybersecurity Enthusiast
