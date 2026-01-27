# 🚀 Production Deployment Guide

## 📋 Overview

This guide transforms the Mini SIEM from simulation mode to a **production-ready security monitoring system** capable of protecting real Linux servers.

> **⚠️ WARNING**: Production deployment involves real firewall changes. Test thoroughly in staging first!

---

## 🎯 Prerequisites

### System Requirements
- **Linux Server**: Ubuntu 20.04+ / CentOS 8+ / RHEL 8+
- **Python**: 3.8 or higher
- **Root Access**: Required for firewall integration
- **RAM**: Minimum 2GB, Recommended 4GB+
- **Storage**: 10GB+ for logs and reports

### Security Considerations
- **Backup**: Backup system configurations before deployment
- **Staging**: Test in non-production environment first
- **Monitoring**: Monitor system performance after deployment
- **Access**: Secure SSH access to avoid lockouts

---

## 📁 Production Directory Structure

```
/opt/mini-siem/
├── src/
│   ├── detection.py
│   ├── log_parser.py
│   └── production_config.py
├── config/
│   ├── siem.conf
│   └── firewall_rules.conf
├── logs/
│   ├── auth.log -> /var/log/auth.log
│   └── siem.log
├── reports/
├── scripts/
│   ├── install.sh
│   ├── uninstall.sh
│   └── backup.sh
└── systemd/
    └── mini-siem.service
```

---

## 🛠️ Step-by-Step Deployment

### Step 1: System Preparation

```bash
# Update system packages
sudo apt update && sudo apt upgrade -y

# Install required packages
sudo apt install -y python3 python3-pip python3-venv systemd

# Create SIEM user (security best practice)
sudo useradd -r -s /bin/false siem
sudo mkdir -p /opt/mini-siem
sudo chown siem:siem /opt/mini-siem
```

### Step 2: Deploy Application Code

```bash
# Clone or copy the project
sudo cp -r /path/to/Mini-SIEM/* /opt/mini-siem/
sudo chown -R siem:siem /opt/mini-siem

# Create Python virtual environment
cd /opt/mini-siem
sudo -u siem python3 -m venv venv
sudo -u siem venv/bin/pip install -r requirements.txt

# Create necessary directories
sudo -u siem mkdir -p /opt/mini-siem/{logs,reports,config,scripts}
```

### Step 3: Production Configuration

Create `/opt/mini-siem/config/siem.conf`:

```ini
[SIEM]
# Production log file (real system logs)
LOG_FILE = /var/log/auth.log
REPORT_DIR = /opt/mini-siem/reports
BLOCK_THRESHOLD = 70
THRESHOLD = 3
TIME_WINDOW = 60

[FIREWALL]
# Firewall integration method
METHOD = iptables
# Alternative: ufw, firewalld
DRY_RUN = false

[ALERTING]
# Email notifications
SMTP_SERVER = smtp.yourcompany.com
SMTP_PORT = 587
SMTP_USER = alerts@yourcompany.com
SMTP_PASSWORD = your_password
ALERT_EMAIL = soc@yourcompany.com

[PERFORMANCE]
# Performance tuning
MAX_MEMORY_MB = 512
LOG_ROTATION = daily
MAX_LOG_SIZE_MB = 100
```

### Step 4: Firewall Integration

Create `/opt/mini-siem/src/firewall_manager.py`:

```python
import subprocess
import logging
from config import siem_config

class FirewallManager:
    def __init__(self):
        self.method = siem_config.get('FIREWALL', 'METHOD', fallback='iptables')
        self.dry_run = siem_config.getboolean('FIREWALL', 'DRY_RUN', fallback=False)
        
    def block_ip(self, ip, reason="SIEM Auto Block"):
        """Block IP using configured firewall method"""
        try:
            if self.method == 'iptables':
                return self._block_ip_iptables(ip, reason)
            elif self.method == 'ufw':
                return self._block_ip_ufw(ip, reason)
            elif self.method == 'firewalld':
                return self._block_ip_firewalld(ip, reason)
            else:
                logging.error(f"Unsupported firewall method: {self.method}")
                return False
        except Exception as e:
            logging.error(f"Failed to block IP {ip}: {e}")
            return False
    
    def _block_ip_iptables(self, ip, reason):
        """Block IP using iptables"""
        rule = f"INPUT -s {ip} -j DROP"
        comment = f"SIEM: {reason}"
        
        cmd = [
            'iptables', '-I', 'INPUT', '-s', ip, 
            '-j', 'DROP', '-m', 'comment', '--comment', comment
        ]
        
        if self.dry_run:
            logging.info(f"[DRY RUN] Would execute: {' '.join(cmd)}")
            return True
            
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            # Save rule to persist reboot
            subprocess.run(['iptables-save'], capture_output=True)
            logging.info(f"Successfully blocked IP {ip} using iptables")
            return True
        else:
            logging.error(f"iptables failed: {result.stderr}")
            return False
    
    def _block_ip_ufw(self, ip, reason):
        """Block IP using UFW"""
        cmd = ['ufw', 'insert', '1', 'deny', 'from', ip, 'to', 'any']
        
        if self.dry_run:
            logging.info(f"[DRY RUN] Would execute: {' '.join(cmd)}")
            return True
            
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            logging.info(f"Successfully blocked IP {ip} using UFW")
            return True
        else:
            logging.error(f"UFW failed: {result.stderr}")
            return False
    
    def unblock_ip(self, ip):
        """Unblock IP (for manual intervention)"""
        # Implementation for unblocking
        pass
    
    def list_blocked_ips(self):
        """List currently blocked IPs"""
        # Implementation for listing blocked IPs
        pass
```

### Step 5: Production Detection Engine

Modify `/opt/mini-siem/src/detection.py` for production:

```python
# Add these imports at the top
import configparser
import logging
from firewall_manager import FirewallManager
from datetime import datetime

# Load production configuration
config = configparser.ConfigParser()
config.read('/opt/mini-siem/config/siem.conf')

# Production paths
LOG_FILE = config.get('SIEM', 'LOG_FILE', fallback='/var/log/auth.log')
REPORT_DIR = config.get('SIEM', 'REPORT_DIR', fallback='/opt/mini-siem/reports')

# Initialize logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/opt/mini-siem/logs/siem.log'),
        logging.StreamHandler()
    ]
)

# Initialize firewall manager
firewall = FirewallManager()

# Update block_ip function for production
def block_ip(ip, reason):
    """Production IP blocking with real firewall"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Log the action
    logging.info(f"Blocking IP {ip} - Reason: {reason}")
    
    # Add to blocklist file
    blocklist_file = os.path.join(REPORT_DIR, "blocked_ips.txt")
    with open(blocklist_file, "a") as f:
        f.write(f"{timestamp} | {ip} | BLOCKED | {reason}\n")
    
    # Apply real firewall rule
    if firewall.block_ip(ip, reason):
        print(f"[RESPONSE] IP {ip} has been BLOCKED ({reason})")
        logging.info(f"Successfully blocked IP {ip}")
        return True
    else:
        print(f"[ERROR] Failed to block IP {ip}")
        logging.error(f"Failed to block IP {ip}")
        return False
```

### Step 6: Systemd Service

Create `/etc/systemd/system/mini-siem.service`:

```ini
[Unit]
Description=Mini SIEM Security Monitoring
After=network.target
Wants=network.target

[Service]
Type=simple
User=siem
Group=siem
WorkingDirectory=/opt/mini-siem
Environment=PATH=/opt/mini-siem/venv/bin
ExecStart=/opt/mini-siem/venv/bin/python /opt/mini-siem/src/detection.py
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

# Security settings
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/mini-siem/logs /opt/mini-siem/reports

[Install]
WantedBy=multi-user.target
```

### Step 7: Enable and Start Service

```bash
# Reload systemd
sudo systemctl daemon-reload

# Enable service to start on boot
sudo systemctl enable mini-siem.service

# Start the service
sudo systemctl start mini-siem.service

# Check status
sudo systemctl status mini-siem.service

# View logs
sudo journalctl -u mini-siem.service -f
```

---

## 🔒 Security Hardening

### File Permissions

```bash
# Secure configuration files
sudo chmod 600 /opt/mini-siem/config/siem.conf
sudo chown siem:siem /opt/mini-siem/config/siem.conf

# Secure log directory
sudo chmod 750 /opt/mini-siem/logs
sudo chown -R siem:siem /opt/mini-siem/logs

# Secure reports directory
sudo chmod 750 /opt/mini-siem/reports
sudo chown -R siem:siem /opt/mini-siem/reports
```

### Log Rotation

Create `/etc/logrotate.d/mini-siem`:

```
/opt/mini-siem/logs/*.log {
    daily
    missingok
    rotate 30
    compress
    delaycompress
    notifempty
    create 640 siem siem
    postrotate
        systemctl reload mini-siem.service
    endscript
}
```

### Access Control

```bash
# Create sudoers entry for SIEM user (if needed)
sudo visudo
# Add: siem ALL=(root) NOPASSWD: /sbin/iptables, /usr/sbin/ufw
```

---

## 📊 Monitoring & Maintenance

### Health Check Script

Create `/opt/mini-siem/scripts/health_check.sh`:

```bash
#!/bin/bash

# Check if SIEM service is running
if systemctl is-active --quiet mini-siem.service; then
    echo "✅ SIEM Service: Running"
else
    echo "❌ SIEM Service: Not Running"
    exit 1
fi

# Check log file accessibility
if [ -r "/var/log/auth.log" ]; then
    echo "✅ Log File: Accessible"
else
    echo "❌ Log File: Not Accessible"
    exit 1
fi

# Check disk space
DISK_USAGE=$(df /opt/mini-siem | tail -1 | awk '{print $5}' | sed 's/%//')
if [ "$DISK_USAGE" -lt 80 ]; then
    echo "✅ Disk Space: OK (${DISK_USAGE}%)"
else
    echo "⚠️ Disk Space: High (${DISK_USAGE}%)"
fi

# Check memory usage
MEMORY_USAGE=$(ps -o pid,ppid,cmd,%mem,%cpu --sort=-%mem -C python | head -2 | tail -1 | awk '{print $4}')
echo "📊 Memory Usage: ${MEMORY_USAGE}%"

echo "🔍 Health Check Complete"
```

### Performance Monitoring

```bash
# Monitor SIEM performance
sudo systemctl status mini-siem.service
sudo journalctl -u mini-siem.service --since "1 hour ago"

# Check blocked IPs
sudo iptables -L INPUT -v -n | grep DROP

# Monitor system resources
htop -u siem
iotop -o
```

---

## 🚨 Troubleshooting

### Common Issues

#### Service Won't Start
```bash
# Check service status
sudo systemctl status mini-siem.service

# Check logs for errors
sudo journalctl -u mini-siem.service -n 50

# Check configuration
sudo -u siem python3 -c "import configparser; c=configparser.ConfigParser(); c.read('/opt/mini-siem/config/siem.conf'); print(c.sections())"
```

#### Permission Issues
```bash
# Check file permissions
ls -la /opt/mini-siem/
ls -la /var/log/auth.log

# Fix permissions
sudo chown -R siem:siem /opt/mini-siem/
sudo chmod 750 /opt/mini-siem/logs/
```

#### Firewall Issues
```bash
# Test firewall rules
sudo iptables -L INPUT -v -n

# Check if IP is blocked
sudo iptables -L INPUT -v -n | grep <IP_ADDRESS>

# Manual unblock (if needed)
sudo iptables -D INPUT -s <IP_ADDRESS> -j DROP
```

### Log Analysis

```bash
# View SIEM logs
sudo tail -f /opt/mini-siem/logs/siem.log

# Search for specific events
grep "BRUTE FORCE" /opt/mini-siem/logs/siem.log

# Check blocked IPs history
cat /opt/mini-siem/reports/blocked_ips.txt
```

---

## 🔄 Backup & Recovery

### Automated Backup Script

Create `/opt/mini-siem/scripts/backup.sh`:

```bash
#!/bin/bash

BACKUP_DIR="/opt/backups/mini-siem"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="mini-siem-backup-${DATE}.tar.gz"

# Create backup directory
mkdir -p "$BACKUP_DIR"

# Backup configuration and data
tar -czf "$BACKUP_DIR/$BACKUP_FILE" \
    /opt/mini-siem/config/ \
    /opt/mini-siem/reports/ \
    /opt/mini-siem/logs/ \
    /etc/systemd/system/mini-siem.service

# Keep only last 7 days of backups
find "$BACKUP_DIR" -name "mini-siem-backup-*.tar.gz" -mtime +7 -delete

echo "Backup completed: $BACKUP_DIR/$BACKUP_FILE"
```

### Recovery Process

```bash
# Stop SIEM service
sudo systemctl stop mini-siem.service

# Restore from backup
tar -xzf /opt/backups/mini-siem/mini-siem-backup-YYYYMMDD_HHMMSS.tar.gz -C /

# Fix permissions
sudo chown -R siem:siem /opt/mini-siem/
sudo chmod 750 /opt/mini-siem/logs/

# Start service
sudo systemctl start mini-siem.service
```

---

## 📈 Scaling & Multi-Server Deployment

### Centralized Logging

For multiple servers, consider:

1. **Rsyslog Configuration**:
   ```bash
   # Forward logs to central SIEM
   echo "*.* @@siem-server:514" | sudo tee -a /etc/rsyslog.d/99-siem.conf
   sudo systemctl restart rsyslog
   ```

2. **Logstash/Fluentd Integration**:
   - Ship logs to central SIEM instance
   - Use structured logging format
   - Implement log retention policies

### High Availability

- **Active-Passive Setup**: Two SIEM instances with failover
- **Load Balancing**: Distribute log processing
- **Database Backend**: PostgreSQL for incident storage
- **Monitoring**: Prometheus + Grafana for SIEM health

---

## ✅ Pre-Deployment Checklist

- [ ] System requirements met
- [ ] Backup created
- [ ] Configuration tested
- [ ] Firewall rules validated
- [ ] Service starts correctly
- [ ] Log monitoring works
- [ ] Email alerts configured
- [ ] Performance baseline established
- [ ] Documentation updated
- [ ] Team training completed

---

## 🎓 Next Steps

1. **Testing**: Run in staging for 1-2 weeks
2. **Monitoring**: Set up alerting for SIEM health
3. **Documentation**: Create runbooks for SOC team
4. **Integration**: Connect with ticketing systems
5. **Compliance**: Generate compliance reports

---

## 📞 Support

For production issues:
1. Check logs: `/opt/mini-siem/logs/siem.log`
2. Review service status: `systemctl status mini-siem.service`
3. Consult troubleshooting section
4. Contact security team for critical issues

---

**🛡️ Your Mini SIEM is now production-ready!**
