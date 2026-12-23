#Code to export all
import subprocess

scripts = [
    "alerts/export_alerts.py",
    "database/export_events.py",
    "alerts/export_alert_history.py",
]

print("\n=== Exporting SIEM Data ===\n")

for script in scripts:
    result = subprocess.run(["python", script])

    if result.returncode != 0:
        print(f"ERROR: {script} failed")
    else:
        print(f"SUCCESS: {script}")

print("\nAll export tasks completed.")
