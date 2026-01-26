# Incident Lifecycle – Mini SIEM

Dokumen ini menjelaskan alur **Incident Lifecycle** pada Mini SIEM, mulai dari event mentah hingga automated response.

## 1. Log Ingestion
Sistem memonitor file `auth.log` secara real-time dan membaca setiap baris log baru (tail-like behavior).

Contoh log:

```bash
Failed password for root from 192.168.1.10 port 22
```

## 2. Event Generation
Setiap log yang relevan akan dikonversi menjadi **security event** dengan Event ID.

| Event ID | Deskripsi |
|--------|----------|
| EVT-1001 | Failed Login |
| EVT-2001 | Brute Force Detected |
| EVT-3001 | Account Compromise |
| EVT-4001 | IP Blocked |

Contoh:
[EVENT EVT-1001] Failed login from 192.168.1.10