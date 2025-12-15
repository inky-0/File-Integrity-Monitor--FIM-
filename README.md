# File Integrity Monitor

Detects unauthorized file changes using cryptographic hashing.

## Features

- Creates baseline snapshots of files
- Detects additions, modifications, deletions, and permission changes
- Supports MD5, SHA1, SHA256, SHA512
- Classifies alerts by severity (critical for executables/configs)
- Generates JSON and HTML reports
- Cross-platform (Windows/Linux/macOS)

## Installation

```bash
git clone https://github.com/yourusername/File-Integrity-Monitor.git
cd File-Integrity-Monitor
```

No dependencies required.

## Usage

```bash
# Run demo
python main.py --demo

# Create baseline
python main.py --init /var/www /etc/nginx

# Check for changes
python main.py --check

# Generate HTML report
python main.py --check --html report.html

# Update baseline after authorized changes
python main.py --update

# View baseline info
python main.py --info
```

## Sample Output

```
============================================================
  SUMMARY
============================================================
  Total Changes:    5
  Added:            3
  Modified:         1
  Deleted:          1
============================================================

🔴 [CRITICAL] ADDED
   Path: /tmp/demo/malware.exe
   New file detected (20 bytes)

🟠 [HIGH] MODIFIED
   Path: /tmp/demo/config.ini
   Content modified (size change: +19 bytes)

🟡 [MEDIUM] DELETED
   Path: /tmp/demo/data.txt
   File removed (was 24 bytes)
```

## Automation

```bash
# Cron job - check every hour
0 * * * * python /path/to/main.py --check -o /var/log/fim_report.json
```

## License

MIT