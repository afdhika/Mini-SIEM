# Incident Lifecycle – Mini SIEM

This document explains the Incident Lifecycle flow in Mini SIEM, from raw event to automated response.

## 1. Log Ingestion
The system monitors the `auth.log` file in real time and reads each new log line (tail-like behavior).

Example log:

``` bash
Password failed for root from 192.168.1.10 port 22
```

## 2. Event Generation
Each relevant log will be converted into a **security event** with an Event ID.

| Event ID | Description |
|--------|----------|
| EVT-1001 | Login Failed |
| EVT-2001 | Brute Force Detected |
| EVT-3001 | Account Compromise |
| EVT-4001 | IP Blocked |

Example:

``` party
[EVENT EVT-1001] Failed login from 192.168.1.10
```

## 3. Event Correlation
Events with the same IP address will be linked using the **Correlation ID** to form a single attack chain.

## 4. Detection & Analysis
The system detects:
- Brute force based on a threshold
- Successful login after brute force
- Increased risk score

## 5. Automated Response
If the risk score exceeds the threshold:
- IP address automatically blocked (firewall simulation)
- Logged to `blocked_ips.txt`

## 6. Reporting
The final results are saved to:
- `incident_report.txt`
- `incident_report.json`

This lifecycle resembles the SOC workflow in an enterprise SIEM.