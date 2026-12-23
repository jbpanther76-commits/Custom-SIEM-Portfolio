#SI0EM Menu
import subprocess

while True:
    print("\n===== MY SIEM =====")
    print("1. View Alerts")
    print("2. View Alert History")
    print("3. Update Alert Status")
    print("4. Update Alert Notes")
    print("5. Clear Alert Notes")
    print("6. Run Failed Login Detector")
    print("7. Run High Severity Detector")
    print("8. Run Suspicious IP Detector")
    print("9. Run All Detectors Once")
    print("10. Run All Detectors")
    print("11. View Database Summary")
    print("12. View Raw Data")
    print("13. View Detection Logs")
    print("14. Export Alerts to CSV")
    print("15. Export Events to CSV")
    print("16. Export Alert History to CSV")
    print("17. Export All Data to CSV")
    print("18. View SIEM Dashboard")
    print("19. Start Event Collector")
    print("20. Exit")

    choice = input("\nSelect an Option: ").strip()

    if choice == "1":
        subprocess.run(["python", "alerts/view_alerts.py"])

    elif choice == "2":
        subprocess.run(["python", "alerts/view_alert_history.py"])

    elif choice == "3":
        subprocess.run(["python", "alerts/update_alert_status.py"])

    elif choice == "4":
        subprocess.run(["python", "alerts/update_alert_notes.py"])

    elif choice == "5":
        subprocess.run(["python", "alerts/clear_alert_notes.py"])

    elif choice == "6":
        subprocess.run(["python", "detection/failed_login_detector.py"])

    elif choice == "7":
        subprocess.run(["python", "detection/high_severity_detector.py"])

    elif choice == "8":
        subprocess.run(["python", "detection/suspicious_ip_detector.py"])

    elif choice == "9":
        subprocess.run(["python", "detection/run_all_detectors.py", "once"])

    elif choice == "10":
        try:
            subprocess.run(["python", "detection/run_all_detectors.py"])
        except KeyboardInterrupt:
            print("\nReturning to SIEM menu.")

    elif choice == "11":
        subprocess.run(["python", "database/view_database_summary.py"])

    elif choice == "12":
        subprocess.run(["python","database/view_events.py"])

    elif choice == "13":
        subprocess.run(["python", "logs/view_detection_logs.py"])

    elif choice == "14":
        subprocess.run(["python", "alerts/export_alerts.py"])

    elif choice == "15":
        subprocess.run(["python", "database/export_events.py"])

    elif choice == "16":
        subprocess.run(["python", "alerts/export_alert_history.py"])

    elif choice == "17":
        subprocess.run(["python", "exports/export_all.py"])

    elif choice == "18":
        subprocess.run(["python", "dashboard/siem_dashboard.py"])

    elif choice == "19":
        try:
            subprocess.run(["python", "collector/event_collector.py"])
        except KeyboardInterrupt:
            print("\nReturning to SIEM menu.")

    elif choice == "20":
        print("Exiting SIEM.")
        break

    else:
        print("Invalid option. Choose 1-20.")
