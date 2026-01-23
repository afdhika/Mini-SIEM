import time
import random
import os
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_FILE = os.path.join(BASE_DIR, "logs", "auth.log")

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

IPS = [
    "192.168.1.10",
    "192.168.1.15",
    "10.10.10.23",
    "172.16.0.8"
]

USERS = ["root", "admin", "test", "user"]

HOSTNAME = "linux-server"
SERVICE = "sshd"

print("Log generator started...")
print("Writing logs to auth.log\n")

while True:
    now = datetime.now().strftime("%b %d %H:%M:%S")
    ip = random.choice(IPS)
    user = random.choice(USERS)

    event_type = random.choices(
        ["FAILED", "SUCCESS"],
        weights=[95, 5] #Chance of failed login is higher
    )[0]

    if event_type == "FAILED":
        log = (
            f"{now} {HOSTNAME} {SERVICE}[1234]: "
            f"Failed password for {user} from {ip} port 22 ssh2\n"
        )
    else:
        log = (
            f"{now} {HOSTNAME} {SERVICE}[1234]: "
            f"Accepted password for {user} from {ip} port 22 ssh2\n"
        )

    with open(LOG_FILE, "a") as f:
        f.write(log)

    print(f"[LOG GENERATED] {log.strip()}")

    time.sleep(random.randint(1, 3))
