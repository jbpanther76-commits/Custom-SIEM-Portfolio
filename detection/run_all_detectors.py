#Code for running all detectors
import subprocess
import time
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.settings import DETECTION_INTERVAL_SECONDS, LOG_DIR

detectors = [
    "detection/failed_login_detector.py",
    "detection/high_severity_detector.py",
    "detection/suspicious_ip_detector.py",
    "detection/port_scan_detector.py",

]

INTERVAL_SECONDS = DETECTION_INTERVAL_SECONDS
LOG_PATH = LOG_DIR / "detection_cycles.log"

def run_detection_cycle():
    start_time = datetime.now()
    run_time = start_time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"\nDetection cycle started: {run_time}")

    success_count = 0
    failure_count = 0

    for detector in detectors:
        print(f"\nRunning {detector}...")

        result = subprocess.run(["python", detector])

        if result.returncode != 0:
            failure_count += 1
            print(f"ERROR: {detector} failed with return code {result.returncode}")
        else:
            success_count += 1
            print(f"SUCCESS: {detector} completed")

    end_time = datetime.now()
    completed_time = end_time.strftime("%Y-%m-%d %H:%M:%S")
    duration = end_time - start_time

    print(f"\nDetection cycle completed: {completed_time}")
    print(f"Detection cycle duration: {duration.total_seconds():.2f} seconds")

    print(f"Detectors successful: {success_count}")
    print(f"Detectors failed: {failure_count}")

    if failure_count == 0:
        print("Detection cycle status: SUCCESS")

    else:
        print("Detection cycle status: COMPLETD WITH ERRORS")

    with open(LOG_PATH, "a") as log_file:
        log_file.write(
            f"{completed_time} | "
            f"duration={duration.total_seconds():.2f}s | "
            f"successful={success_count} | "
            f"failed={failure_count} | "
            f"status={'SUCCESS' if failure_count == 0 else 'COMPLETED WITH ERRORS'}\n"
    )

if len(sys.argv) > 1 and sys.argv[1].lower() in ("once", "--once"):
    run_detection_cycle()
else:
    try:
        while True:
            run_detection_cycle()
            print(f"\nWaiting {INTERVAL_SECONDS} seconds before next cycle...")
            time.sleep(INTERVAL_SECONDS)
    except KeyboardInterrupt:
        print("\nContinous detection stopped by user.")

