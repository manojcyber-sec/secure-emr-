import hashlib
import datetime

previous_hash = "0"

def log_action(user, action):
    global previous_hash
    timestamp = str(datetime.datetime.now())
    data = user + action + timestamp + previous_hash
    new_hash = hashlib.sha256(data.encode()).hexdigest()

    with open("audit_log.txt", "a") as f:
        f.write(f"{timestamp} | {user} | {action} | {new_hash}\n")

    previous_hash = new_hash
