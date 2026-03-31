"""
HIDS Core Module
Handles file integrity monitoring, SSH log analysis, and suspicious command detection
"""

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from email_alerts import EmailAlerter

class HIDSCore:
    def __init__(self, config_path="config.json"):
        self.config = self.load_config(config_path)
        self.baseline_file = "baseline.json"
        self.alerts = []
        self.email_alerter = EmailAlerter(self.config)
        
    def load_config(self, config_path):
        """Load configuration from JSON file"""
        try:
            with open(config_path, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            # Return default config if file doesn't exist
            return {
                "monitored_files": ["/etc/passwd", "/etc/group", "/etc/shadow"],
                "ssh_threshold": 3,
                "suspicious_commands": ["rm -rf", "nmap", "chmod 777", "curl http"],
                "email_alerts": False
            }
    
    def calculate_hash(self, filepath):
        """Calculate SHA-256 hash of a file"""
        try:
            sha256_hash = hashlib.sha256()
            with open(filepath, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except Exception as e:
            return None
    
    def create_baseline(self):
        """Create baseline of monitored files"""
        baseline = {}
        created_count = 0
        
        for filepath in self.config["monitored_files"]:
            if os.path.exists(filepath):
                file_hash = self.calculate_hash(filepath)
                if file_hash:
                    baseline[filepath] = {
                        "hash": file_hash,
                        "timestamp": datetime.now().isoformat()
                    }
                    created_count += 1
        
        with open(self.baseline_file, 'w') as f:
            json.dump(baseline, f, indent=4)
        
        return created_count, len(self.config["monitored_files"])
    
    def check_integrity(self):
        """Check file integrity against baseline"""
        if not os.path.exists(self.baseline_file):
            return False, "Baseline not found. Please initialize baseline first."
        
        with open(self.baseline_file, 'r') as f:
            baseline = json.load(f)
        
        changes_detected = []
        
        for filepath, baseline_data in baseline.items():
            if not os.path.exists(filepath):
                alert = f"⚠️ FILE DELETED: {filepath}"
                changes_detected.append(alert)
                self.add_alert("File Integrity", alert)
            else:
                current_hash = self.calculate_hash(filepath)
                if current_hash != baseline_data["hash"]:
                    alert = f"⚠️ FILE MODIFIED: {filepath}"
                    changes_detected.append(alert)
                    self.add_alert("File Integrity", alert)
        
        if not changes_detected:
            return True, "✓ All files match baseline. No changes detected."
        else:
            return True, changes_detected
    
    def check_ssh_logs(self):
        """Check SSH logs for failed login attempts"""
        log_paths = ["/var/log/auth.log", "/var/log/secure"]
        failed_attempts = {}
        
        for log_path in log_paths:
            if os.path.exists(log_path):
                try:
                    with open(log_path, 'r', errors='ignore') as f:
                        for line in f:
                            if "Failed password" in line or "authentication failure" in line.lower():
                                # Extract IP or username
                                parts = line.split()
                                identifier = "unknown"
                                
                                # Try to find IP address
                                for part in parts:
                                    if part.startswith("from") and len(parts) > parts.index(part) + 1:
                                        identifier = parts[parts.index(part) + 1]
                                        break
                                    elif "rhost=" in part:
                                        identifier = part.split("=")[1]
                                        break
                                
                                failed_attempts[identifier] = failed_attempts.get(identifier, 0) + 1
                except PermissionError:
                    return False, "Permission denied. Run with sudo to access SSH logs."
        
        if not failed_attempts:
            return True, "✓ No failed SSH login attempts detected."
        
        # Check threshold
        threshold = self.config.get("ssh_threshold", 3)
        alerts = []
        
        for identifier, count in failed_attempts.items():
            if count >= threshold:
                alert = f"🚨 BRUTE FORCE DETECTED: {count} failed attempts from {identifier}"
                alerts.append(alert)
                self.add_alert("SSH Security", alert)
        
        if not alerts:
            return True, f"✓ Failed login attempts detected but below threshold ({threshold})"
        
        return True, alerts
    
    def check_suspicious_commands(self):
        """Check bash history for suspicious commands"""
        history_path = os.path.expanduser("~/.bash_history")
        
        if not os.path.exists(history_path):
            return True, "No bash history found."
        
        suspicious_found = []
        suspicious_patterns = self.config.get("suspicious_commands", [])
        
        try:
            with open(history_path, 'r', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    for pattern in suspicious_patterns:
                        if pattern in line:
                            alert = f"⚠️ Suspicious command found: '{line.strip()}' (Line {line_num})"
                            suspicious_found.append(alert)
                            self.add_alert("Command Monitor", alert)
                            break
        except Exception as e:
            return False, f"Error reading history: {str(e)}"
        
        if not suspicious_found:
            return True, "✓ No suspicious commands detected in bash history."
        
        return True, suspicious_found
    
    def add_alert(self, category, message):
        """Add an alert to the alerts list"""
        alert = {
            "timestamp": datetime.now().isoformat(),
            "category": category,
            "message": message
        }
        self.alerts.append(alert)
        
        # Send email alert for critical categories
        critical_categories = ["SSH Security", "File Integrity", "Real-time Monitor"]
        if category in critical_categories and self.config.get("email_alerts", False):
            try:
                success, result = self.email_alerter.send_alert(category, message)
                if not success:
                    print(f"[Email Alert Failed] {result}")
            except Exception as e:
                print(f"[Email Error] {str(e)}")
    
    def get_alerts(self):
        """Return all alerts"""
        return self.alerts
    
    def clear_alerts(self):
        """Clear all alerts"""
        self.alerts = []
