# Attack Simulation

Mini SIEM supports simulation of various types of log-based attacks.

## 1. Brute Force Attack
Characteristics:
- Many failed logins
- Same IP address
- Short time window

Detection:

```bash
EVT-2001 – Brute Force Detected
MITRE: T1110
```

## 2. Password Spray
Characteristics:
- Many users
- Same IP address
- Same password

Impact:
- Risk score increases gradually
- Difficult to detect without correlation

## 3. Account Compromise
Characteristics:
- Failed login → Accepted password
- Previous IP address has been brute-forced

Detection:

```bash
EVT-3001 – Account Compromise
```

## 4. Automated Blocking
If risk score ≥ 70:
- IP address automatically blocked
- Recorded as EVT-4001

## Simulation Purpose
- Test detection logic
- Demonstrate SOC workflow
- Demonstrating SIEM capabilities