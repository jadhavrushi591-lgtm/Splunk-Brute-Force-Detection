# SOC Incident Investigation Report

## 1. Incident Details

| Field | Details |
|---|---|
| Incident ID | SOC-001 |
| Incident Name | Suspected Windows Brute Force Activity |
| Analyst | Rushikesh Jadhav |
| Environment | Controlled SOC Lab |
| SIEM | Splunk Enterprise |
| Severity | Medium (Lab Assessment) |
| Source IP | 192.168.95.131 |
| Target Account | SOC_Test |
| Status | Investigation Completed |

## 2. Executive Summary

Suspicious failed authentication activity was investigated using Splunk Enterprise. Windows Security Event Logs were analyzed to identify failed network logon attempts, source IP addresses, and targeted user accounts.

A threshold-based brute force detection rule was configured and validated using synthetic events in a controlled lab environment.

## 3. Detection and Investigation

- Event ID 4625: Failed logon.
- Event ID 4624: Successful logon.
- Logon Type 3: Network logon.
- Source IP: 192.168.95.131.
- Target account: SOC_Test.
- Failure reason: Incorrect password.

Two actual failed authentication events were observed.

## 4. Brute Force Detection Rule

```spl
index=windows_events EventCode=4625 Logon_Type=3
| bin _time span=5m
| stats count as failed_attempts by _time Source_Network_Address
| where failed_attempts >= 5
```

The detection rule identifies five or more failed network logon attempts from the same source IP within a five-minute time bucket.

## 5. Detection Validation

- Five synthetic failed authentication events were generated.
- The detection query returned one matching result.
- A scheduled detection search was configured.
- Four successful scheduled test search executions were verified.
- Actual observed authentication failures did not meet the configured detection threshold.
- Alert action delivery was not independently verified.

## 6. Successful Login Investigation

```spl
index=windows_events EventCode=4624 Logon_Type=3 Source_Network_Address="192.168.95.131"
| table _time host Account_Name Source_Network_Address
```

No matching successful network logon events were found in the available logs for the investigated source IP.

## 7. Recommended Response Actions

- Monitor repeated authentication failures.
- Review suspicious source IP addresses.
- Investigate targeted user accounts.
- Review account lockout policies.
- Restrict unnecessary SMB access.
- Escalate confirmed suspicious activity to SOC L2.
- Remove temporary lab firewall rules and test accounts after testing.

## 8. Practical Evidence

- [Failed Login Detection](screenshots/01-Failed-Login-Detection.png)
- [Synthetic Brute Force Detection](screenshots/02-Synthetic-Brute-Force-Detection.png)
- [Automated Alert Configuration](screenshots/03-Automated-Alert-Configuration.png)
- [Scheduled Alert Validation](screenshots/04-Scheduled-Alert-Validation.png)
- [Successful Login Investigation](screenshots/05-Successful-Login-Investigation.png)

## 9. Final Conclusion

The investigation demonstrated practical skills in Windows security monitoring, SPL query development, threshold-based detection, scheduled search validation, and incident investigation using Splunk SIEM.

The brute force detection logic was successfully validated using synthetic data. No matching successful network logon was observed from the investigated source IP. However, the available evidence does not establish that a real brute force threshold was reached or conclusively rule out compromise.

This project was conducted for educational purposes in a controlled cybersecurity lab environment.

**Prepared by:** Rushikesh Jadhav

**Role:** Aspiring SOC Analyst L1
