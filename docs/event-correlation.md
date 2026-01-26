# Event Correlation in Mini SIEM

Event correlation is used to combine multiple events into a single security incident.

## What is a Correlation ID?
A Correlation ID is a unique UUID assigned when the first event occurs from an IP address.

Example:

```bash
Correlation ID: 743b7ddc-a8ef-4d91-86c1-623914037de1
```

## How Correlation Works
1. First failed login → Correlation ID created
2. Subsequent failed logins → use the same Correlation ID
3. Brute force detected → remains the same Correlation ID
4. Compromise / Block → remains the same incident

## Example Flow

```bash
EVT-1001 → EVT-1001 → EVT-2001 → EVT-3001 → EVT-4001
```

All of the above events **represent a single attack**, not separate incidents.

## Benefits of Correlation
- Avoids alert flooding
- Simplifies incident investigation
- Approximates the workings of SIEMs like Splunk/QRadar