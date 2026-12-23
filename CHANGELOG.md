# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased] - Portfolio Documentation Clarification

### Documentation

- Updated portfolio architecture and security descriptions.
- Corrected GitHub CI references.
- Removed unavailable screenshot references.
- Clarified startup and mTLS configuration prerequisites.
- Distinguished the legacy macOS forwarder from authenticated ingestion.
- Documented the verified 329-test regression baseline.
- Corrected documentation spelling and MIT license typography.

No application code or CI workflow changes are included.

Historical release sections below retain their recorded
development milestones and test counts.

## [v1.2.0] - Detection Metadata and MITRE ATT&CK Integration

### Added
- Unique rule IDs and rule names for all four detection rules
- MITRE ATT&CK tactic and technique metadata for brute-force and port-scan detection
- SQLite alert fields for rule_id, rule_name, mitre_tactic, and mitre_technique
- Rule metadata displayed in the Alerts table
- Rule metadata displayed on individual Alert Details pages
- Automated tests for MITRE metadata storage and web rendering

### Changed
- Updated alert database queries to retrieve detection-rule metadata
- Expanded Alerts table with Rule ID, Rule Name, MITRE Tactic, and MITRE Technique columns
- Added N/A handling for alerts without assigned rule metadata
- Corrected brute-force rule-name spelling for consistency
- Updated README with detection-rule documentation and MITRE ATT&CK mappings

### Testing
- 16 automated tests passing
- 5 detection tests covering alert creation, correlation behavior, and metadata persistence
- 11 web tests covering authentication, page routing, and MITRE metadata rendering
- Verified live brute-force and port-scan alert metadata in SQLite
- Verified rule metadata on the Alerts and Alert Details pages

## [v1.1.0] - Live Detection and Correlation Release

### Added
- Live port-scan detection using unique destination-port correlation
- Destination port support in event parsing and SQLite event storage
- Rolling failed-login detection window
- Automatic collector and continuous detector startup through 'start_siem.sh'
- Automated detector tests for brute-force correlation and port-scan storage

### Changed
- Failed-login alerts now update the existing active alert as attempt counts increase
- Failed-login duplicate suppression now tracks active incidents instead of exact attempt counts
- High severity detector excludes failed-login and port-scan events handled by dedicated correlation rules
- Detection cycle interval reduced for faster live alert generation
- Web interface timestamps display in a cleaner 'YYYY-MM-DD HH:MM:SS' format
- Detection runner supports both 'once' and '--once'

## Testing
- 12 automated tests passing
- Live TCP-to-alert port-scan detection validated
- Rolling failed-login correlation validated
- Alert count updates validated without duplicate alert creation

## [v1.0.1] - Polished Portfolio Release

### Added
- Portfolio-ready README improvements
- Dashboard, Alerts, Alert Details, and Events screenshot
- Automated pytest coverage for core web routes
- Safe 'env.example' configuration template
- 'pytest.ini' for controlled test discovery
- GitHub release tagging and repository publishing workflow

### Changed
- Dashboard layout redesigned for more compact SOC-style presentation
- Summary cards condensed into a four-column layout
- Dashboard charts, reorganized into two-column groups
- Activity, source, hostname, username, event type, and high-severity panels visually grouped
- Dashboard title area enhanced with a security operations subtitle
- README expanded with architecture, installation, security, detection, usage, testing, and portfolio sections

### Security
- HTTPS/TLS enabled
- Secure, HttpOnly, SameSite session cookies
- CSRF protection for login and alert update forms
- Password hashing with Werkzeug
- Temporary login lockout protection
- Security response headers
- Gunicorn production-style serving
- Access/error logging with automatic log rotation

### Testing
- 9 automated web tests passing
- End-to-end validation completed from TCP event ingestion through detection, alert creation, and web review

## [v1.0.0] - Initial Portfolio Release

### Added
- TCP security event collector
- Event parsing and normalization
- SQLite event, alert, and alert-history storage
- Failed-login detection
- High-severity event detection
- Suspicious source IP detection
- Alert lifecycle management
- Alert notes and audit history
- Flask dashboard and analyst interface
- Events, Alerts, History, Event Details, and Alert Details pages
- Filtering and pagination
- Authentication and logout
- Git version control
- Initial project documentation
