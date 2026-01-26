# Risk Scoring Model

Mini SIEM uses risk-based detection to determine the threat level.

## Risk Score Components

| Condition | Score |
|------|------|
| ≥ 3 failed attempts | +30 |
| ≥ 5 failed attempts | +20 |
| Successful login after brute force | +50 |

Maximum score: **100**

## Example
- 3 failed attempts → 30
- 5 failed attempts → 50
- Brute force + successful login → 100

## Threshold
| Risk Score | Action |
|----------|-----|
| < 70 | Monitoring |
| ≥ 70 | IP Blocked |

## Why Risk-Based?

- Not all brute force attacks are immediately critical
- Reduces false positives
- Mimics modern SIEM approaches

This model prioritizes impact, not just the number of events.