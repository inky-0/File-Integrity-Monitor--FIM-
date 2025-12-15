import os
import hashlib
import json
import fnmatch
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path


class ChangeType(Enum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    PERMISSION_CHANGED = "permission_changed"
    UNCHANGED = "unchanged"


class AlertSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class FileRecord:
    path: str
    hash_value: str
    size: int
    modified_time: float
    permissions: str
    hash_algorithm: str = "sha256"
    
    def to_dict(self) -> Dict:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'FileRecord':
        return cls(**data)


@dataclass
class FileChange:
    path: str
    change_type: ChangeType
    severity: AlertSeverity
    old_record: Optional[FileRecord] = None
    new_record: Optional[FileRecord] = None
    timestamp: datetime = field(default_factory=datetime.now)
    details: str = ""
    
    def to_dict(self) -> Dict:
        return {
            "path": self.path,
            "change_type": self.change_type.value,
            "severity": self.severity.value,
            "timestamp": self.timestamp.isoformat(),
            "details": self.details,
            "old_hash": self.old_record.hash_value if self.old_record else None,
            "new_hash": self.new_record.hash_value if self.new_record else None,
            "old_size": self.old_record.size if self.old_record else None,
            "new_size": self.new_record.size if self.new_record else None
        }


class HashCalculator:
    
    SUPPORTED_ALGORITHMS = ["md5", "sha1", "sha256", "sha512"]
    
    @staticmethod
    def calculate_hash(filepath: str, algorithm: str = "sha256") -> Optional[str]:
        if algorithm not in HashCalculator.SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        
        try:
            hasher = hashlib.new(algorithm)
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(65536), b''):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except (IOError, OSError, PermissionError):
            return None
    
    @staticmethod
    def quick_hash(data: bytes, algorithm: str = "sha256") -> str:
        hasher = hashlib.new(algorithm)
        hasher.update(data)
        return hasher.hexdigest()


class SensitivityRules:
    
    CRITICAL_PATTERNS = [
        "*.exe", "*.dll", "*.sys", "*.bat", "*.cmd", "*.ps1", "*.sh", "*.bash",
        "/etc/passwd", "/etc/shadow", "/etc/sudoers", "*.pem", "*.key", "*.crt",
        "authorized_keys", "id_rsa*", "web.config", "httpd.conf", "nginx.conf", "sshd_config"
    ]
    
    HIGH_PATTERNS = [
        "*.php", "*.asp", "*.aspx", "*.jsp", "*.py", "*.rb", "*.js", "*.cgi",
        "*.htaccess", "*.htpasswd", ".env", "config.*", "settings.*",
        "database.yml", "secrets.yml", "wp-config.php"
    ]
    
    MEDIUM_PATTERNS = ["*.html", "*.htm", "*.css", "*.xml", "*.json", "*.yaml", "*.yml", "*.ini", "*.cfg"]
    
    EXCLUDE_PATTERNS = [
        "*.tmp", "*.temp", "*.swp", "*~", "*.pyc", "__pycache__",
        "*.cache", ".cache", "*.lock", "node_modules", ".git", ".svn", "*.pid"
    ]
    
    @classmethod
    def get_severity(cls, filepath: str) -> AlertSeverity:
        filename = os.path.basename(filepath).lower()
        filepath_lower = filepath.lower()
        
        for pattern in cls.CRITICAL_PATTERNS:
            if fnmatch.fnmatch(filename, pattern.lower()) or pattern.lower() in filepath_lower:
                return AlertSeverity.CRITICAL
        
        for pattern in cls.HIGH_PATTERNS:
            if fnmatch.fnmatch(filename, pattern.lower()) or pattern.lower() in filepath_lower:
                return AlertSeverity.HIGH
        
        for pattern in cls.MEDIUM_PATTERNS:
            if fnmatch.fnmatch(filename, pattern.lower()):
                return AlertSeverity.MEDIUM
        
        return AlertSeverity.LOW
    
    @classmethod
    def should_exclude(cls, filepath: str, custom_excludes: List[str] = None) -> bool:
        filename = os.path.basename(filepath)
        all_excludes = cls.EXCLUDE_PATTERNS + (custom_excludes or [])
        
        for pattern in all_excludes:
            if fnmatch.fnmatch(filename, pattern):
                return True
            if pattern in filepath:
                return True
        
        return False


class BaselineManager:
    
    def __init__(self, baseline_path: str = "fim_baseline.json"):
        self.baseline_path = baseline_path
        self.records: Dict[str, FileRecord] = {}
        self.metadata: Dict = {
            "created": None,
            "last_updated": None,
            "hash_algorithm": "sha256",
            "total_files": 0,
            "monitored_paths": []
        }
    
    def create_baseline(self, paths: List[str], algorithm: str = "sha256",
                       exclude_patterns: List[str] = None, 
                       progress_callback=None) -> int:
        self.records.clear()
        self.metadata["hash_algorithm"] = algorithm
        self.metadata["created"] = datetime.now().isoformat()
        self.metadata["monitored_paths"] = paths
        
        files_processed = 0
        
        for base_path in paths:
            if os.path.isfile(base_path):
                if not SensitivityRules.should_exclude(base_path, exclude_patterns):
                    record = self._create_file_record(base_path, algorithm)
                    if record:
                        self.records[base_path] = record
                        files_processed += 1
            elif os.path.isdir(base_path):
                for root, dirs, files in os.walk(base_path):
                    dirs[:] = [d for d in dirs if not SensitivityRules.should_exclude(
                        os.path.join(root, d), exclude_patterns)]
                    
                    for filename in files:
                        filepath = os.path.join(root, filename)
                        
                        if SensitivityRules.should_exclude(filepath, exclude_patterns):
                            continue
                        
                        record = self._create_file_record(filepath, algorithm)
                        if record:
                            self.records[filepath] = record
                            files_processed += 1
                            
                            if progress_callback and files_processed % 100 == 0:
                                progress_callback(files_processed)
        
        self.metadata["total_files"] = len(self.records)
        self.metadata["last_updated"] = datetime.now().isoformat()
        
        return files_processed
    
    def _create_file_record(self, filepath: str, algorithm: str) -> Optional[FileRecord]:
        try:
            stat_info = os.stat(filepath)
            hash_value = HashCalculator.calculate_hash(filepath, algorithm)
            
            if hash_value is None:
                return None
            
            if os.name == 'nt':
                permissions = oct(stat_info.st_mode)[-3:]
            else:
                permissions = oct(stat_info.st_mode)[-4:]
            
            return FileRecord(
                path=filepath,
                hash_value=hash_value,
                size=stat_info.st_size,
                modified_time=stat_info.st_mtime,
                permissions=permissions,
                hash_algorithm=algorithm
            )
        except (OSError, IOError, PermissionError):
            return None
    
    def save_baseline(self) -> bool:
        try:
            data = {
                "metadata": self.metadata,
                "records": {path: record.to_dict() for path, record in self.records.items()}
            }
            with open(self.baseline_path, 'w') as f:
                json.dump(data, f, indent=2)
            return True
        except (IOError, OSError):
            return False
    
    def load_baseline(self) -> bool:
        try:
            with open(self.baseline_path, 'r') as f:
                data = json.load(f)
            
            self.metadata = data.get("metadata", {})
            self.records = {
                path: FileRecord.from_dict(record_data)
                for path, record_data in data.get("records", {}).items()
            }
            return True
        except (IOError, OSError, json.JSONDecodeError):
            return False
    
    def baseline_exists(self) -> bool:
        return os.path.exists(self.baseline_path)


class IntegrityChecker:
    
    def __init__(self, baseline_manager: BaselineManager):
        self.baseline = baseline_manager
        self.changes: List[FileChange] = []
    
    def check_integrity(self, exclude_patterns: List[str] = None,
                       progress_callback=None) -> List[FileChange]:
        self.changes.clear()
        algorithm = self.baseline.metadata.get("hash_algorithm", "sha256")
        monitored_paths = self.baseline.metadata.get("monitored_paths", [])
        
        current_files: Set[str] = set()
        files_checked = 0
        
        for base_path in monitored_paths:
            if os.path.isfile(base_path):
                if not SensitivityRules.should_exclude(base_path, exclude_patterns):
                    current_files.add(base_path)
            elif os.path.isdir(base_path):
                for root, dirs, files in os.walk(base_path):
                    dirs[:] = [d for d in dirs if not SensitivityRules.should_exclude(
                        os.path.join(root, d), exclude_patterns)]
                    
                    for filename in files:
                        filepath = os.path.join(root, filename)
                        if not SensitivityRules.should_exclude(filepath, exclude_patterns):
                            current_files.add(filepath)
        
        for filepath in current_files:
            files_checked += 1
            
            if progress_callback and files_checked % 100 == 0:
                progress_callback(files_checked)
            
            if filepath in self.baseline.records:
                change = self._check_file_modification(filepath, algorithm)
                if change:
                    self.changes.append(change)
            else:
                change = self._create_added_change(filepath, algorithm)
                if change:
                    self.changes.append(change)
        
        for filepath in self.baseline.records:
            if filepath not in current_files:
                change = self._create_deleted_change(filepath)
                self.changes.append(change)
        
        self.changes.sort(key=lambda x: (
            list(AlertSeverity).index(x.severity),
            x.timestamp
        ))
        
        return self.changes
    
    def _check_file_modification(self, filepath: str, algorithm: str) -> Optional[FileChange]:
        old_record = self.baseline.records[filepath]
        
        try:
            stat_info = os.stat(filepath)
            current_hash = HashCalculator.calculate_hash(filepath, algorithm)
            
            if current_hash is None:
                return None
            
            if os.name == 'nt':
                current_permissions = oct(stat_info.st_mode)[-3:]
            else:
                current_permissions = oct(stat_info.st_mode)[-4:]
            
            new_record = FileRecord(
                path=filepath,
                hash_value=current_hash,
                size=stat_info.st_size,
                modified_time=stat_info.st_mtime,
                permissions=current_permissions,
                hash_algorithm=algorithm
            )
            
            if old_record.hash_value != current_hash:
                severity = SensitivityRules.get_severity(filepath)
                size_diff = new_record.size - old_record.size
                details = f"Content modified (size change: {size_diff:+d} bytes)"
                
                return FileChange(
                    path=filepath,
                    change_type=ChangeType.MODIFIED,
                    severity=severity,
                    old_record=old_record,
                    new_record=new_record,
                    details=details
                )
            
            if old_record.permissions != current_permissions:
                return FileChange(
                    path=filepath,
                    change_type=ChangeType.PERMISSION_CHANGED,
                    severity=AlertSeverity.MEDIUM,
                    old_record=old_record,
                    new_record=new_record,
                    details=f"Permissions changed from {old_record.permissions} to {current_permissions}"
                )
            
        except (OSError, IOError, PermissionError):
            return None
        
        return None
    
    def _create_added_change(self, filepath: str, algorithm: str) -> Optional[FileChange]:
        try:
            stat_info = os.stat(filepath)
            current_hash = HashCalculator.calculate_hash(filepath, algorithm)
            
            if current_hash is None:
                return None
            
            if os.name == 'nt':
                permissions = oct(stat_info.st_mode)[-3:]
            else:
                permissions = oct(stat_info.st_mode)[-4:]
            
            new_record = FileRecord(
                path=filepath,
                hash_value=current_hash,
                size=stat_info.st_size,
                modified_time=stat_info.st_mtime,
                permissions=permissions,
                hash_algorithm=algorithm
            )
            
            severity = SensitivityRules.get_severity(filepath)
            
            return FileChange(
                path=filepath,
                change_type=ChangeType.ADDED,
                severity=severity,
                new_record=new_record,
                details=f"New file detected ({stat_info.st_size} bytes)"
            )
            
        except (OSError, IOError, PermissionError):
            return None
    
    def _create_deleted_change(self, filepath: str) -> FileChange:
        old_record = self.baseline.records[filepath]
        severity = SensitivityRules.get_severity(filepath)
        
        if severity == AlertSeverity.LOW:
            severity = AlertSeverity.MEDIUM
        
        return FileChange(
            path=filepath,
            change_type=ChangeType.DELETED,
            severity=severity,
            old_record=old_record,
            details=f"File removed (was {old_record.size} bytes)"
        )


class ReportGenerator:
    
    @staticmethod
    def generate_summary(changes: List[FileChange]) -> Dict:
        summary = {
            "total_changes": len(changes),
            "by_type": {
                "added": 0,
                "modified": 0,
                "deleted": 0,
                "permission_changed": 0
            },
            "by_severity": {
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0
            },
            "critical_files": [],
            "scan_time": datetime.now().isoformat()
        }
        
        for change in changes:
            summary["by_type"][change.change_type.value] += 1
            summary["by_severity"][change.severity.value] += 1
            
            if change.severity in [AlertSeverity.CRITICAL, AlertSeverity.HIGH]:
                summary["critical_files"].append({
                    "path": change.path,
                    "type": change.change_type.value,
                    "severity": change.severity.value
                })
        
        return summary
    
    @staticmethod
    def to_json(changes: List[FileChange], include_summary: bool = True) -> str:
        data = {
            "changes": [change.to_dict() for change in changes]
        }
        
        if include_summary:
            data["summary"] = ReportGenerator.generate_summary(changes)
        
        return json.dumps(data, indent=2)
    
    @staticmethod
    def generate_html_report(changes: List[FileChange], baseline_metadata: Dict) -> str:
        summary = ReportGenerator.generate_summary(changes)
        critical_count = summary["by_severity"]["critical"]
        high_count = summary["by_severity"]["high"]
        
        if critical_count > 0:
            status, status_color = "CRITICAL", "#dc3545"
        elif high_count > 0:
            status, status_color = "WARNING", "#ffc107"
        elif summary["total_changes"] > 0:
            status, status_color = "CHANGES DETECTED", "#17a2b8"
        else:
            status, status_color = "CLEAN", "#28a745"
        
        severity_colors = {"critical": "#dc3545", "high": "#fd7e14", "medium": "#ffc107", "low": "#17a2b8"}
        type_icons = {"added": "➕", "modified": "✏️", "deleted": "❌", "permission_changed": "🔐"}
        
        change_rows = ""
        for change in changes[:50]:
            color = severity_colors.get(change.severity.value, "#6c757d")
            icon = type_icons.get(change.change_type.value, "•")
            change_rows += f"<tr><td>{icon} {change.change_type.value.upper()}</td><td style='color:{color};font-weight:bold;'>{change.severity.value.upper()}</td><td style='word-break:break-all;'>{change.path}</td><td>{change.details}</td></tr>"
        
        if not change_rows:
            change_rows = '<tr><td colspan="4" style="text-align:center;">No changes detected</td></tr>'
        
        return f"""<!DOCTYPE html>
<html><head><title>File Integrity Report</title>
<style>body{{font-family:Arial,sans-serif;margin:20px;background:#f5f5f5;}}.container{{max-width:1200px;margin:0 auto;background:white;padding:20px;border-radius:8px;box-shadow:0 2px 4px rgba(0,0,0,0.1);}}h1{{color:#333;border-bottom:2px solid #007bff;padding-bottom:10px;}}.status-badge{{display:inline-block;padding:10px 20px;border-radius:5px;color:white;font-weight:bold;background:{status_color};}}.summary-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:15px;margin:20px 0;}}.summary-card{{background:#f8f9fa;padding:15px;border-radius:8px;text-align:center;}}.summary-card h3{{margin:0;color:#666;font-size:12px;text-transform:uppercase;}}.summary-card .value{{font-size:28px;font-weight:bold;color:#333;}}table{{width:100%;border-collapse:collapse;margin:20px 0;}}th,td{{padding:10px;text-align:left;border-bottom:1px solid #ddd;}}th{{background:#007bff;color:white;}}tr:hover{{background:#f5f5f5;}}.meta{{color:#666;font-size:12px;margin-bottom:20px;}}</style></head>
<body><div class="container"><h1>File Integrity Monitor Report</h1>
<p class="meta">Baseline created: {baseline_metadata.get('created', 'N/A')} | Files monitored: {baseline_metadata.get('total_files', 0)}</p>
<div style="margin:20px 0;"><span class="status-badge">{status}</span></div>
<div class="summary-grid"><div class="summary-card"><h3>Total Changes</h3><div class="value">{summary['total_changes']}</div></div><div class="summary-card"><h3>Added</h3><div class="value" style="color:#28a745;">{summary['by_type']['added']}</div></div><div class="summary-card"><h3>Modified</h3><div class="value" style="color:#ffc107;">{summary['by_type']['modified']}</div></div><div class="summary-card"><h3>Deleted</h3><div class="value" style="color:#dc3545;">{summary['by_type']['deleted']}</div></div><div class="summary-card"><h3>Critical</h3><div class="value" style="color:#dc3545;">{summary['by_severity']['critical']}</div></div><div class="summary-card"><h3>High</h3><div class="value" style="color:#fd7e14;">{summary['by_severity']['high']}</div></div></div>
<h2>Detected Changes</h2><table><tr><th>Type</th><th>Severity</th><th>File Path</th><th>Details</th></tr>{change_rows}</table>
<p class="meta">Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p></div></body></html>"""