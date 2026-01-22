from datetime import datetime

log_file = "../logs/auth.log"

parsed_logs = []

with open(log_file, "r") as f:
    for line in f:
        line = line.strip()

        if not line:
            continue

        parts = line.split()

        date = parts[0]
        time = parts[1]
        event = parts[2]

        user = parts[3].split("=")[1]
        ip = parts[4].split("=")[1]

        timestamp = datetime.strptime(
            f"{date} {time}",
            "%Y-%m-%d %H:%M:%S"
        )

        parsed_logs.append({
            "timestamp": timestamp,
            "event": event,
            "user": user,
            "ip": ip
        })

for log in parsed_logs:
    print(log)
