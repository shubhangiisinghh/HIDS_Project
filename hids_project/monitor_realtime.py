"""
Real-time File Monitoring Module
Uses inotify to watch for file changes in real-time
"""

import threading
import os
from datetime import datetime

try:
    from inotify_simple import INotify, flags
    INOTIFY_AVAILABLE = True
except ImportError:
    INOTIFY_AVAILABLE = False

class RealtimeMonitor:
    def __init__(self, hids_core):
        self.hids_core = hids_core
        self.monitoring = False
        self.monitor_thread = None
        self.inotify = None
        
    def start_monitoring(self):
        """Start real-time file monitoring"""
        if not INOTIFY_AVAILABLE:
            return False, "inotify_simple not installed. Run: pip install inotify_simple"
        
        if self.monitoring:
            return False, "Monitoring is already running"
        
        self.monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitor_files, daemon=True)
        self.monitor_thread.start()
        
        return True, "Real-time monitoring started"
    
    def stop_monitoring(self):
        """Stop real-time file monitoring"""
        self.monitoring = False
        if self.inotify:
            try:
                self.inotify.close()
            except:
                pass
        return True, "Real-time monitoring stopped"
    
    def _monitor_files(self):
        """Internal method to monitor files using inotify"""
        try:
            self.inotify = INotify()
            watch_flags = flags.MODIFY | flags.DELETE | flags.CREATE
            
            # Add watches for monitored files
            watch_descriptors = {}
            for filepath in self.hids_core.config.get("monitored_files", []):
                if os.path.exists(filepath):
                    try:
                        wd = self.inotify.add_watch(filepath, watch_flags)
                        watch_descriptors[wd] = filepath
                    except Exception as e:
                        pass
            
            # Watch for events
            while self.monitoring:
                events = self.inotify.read(timeout=1000)
                
                for event in events:
                    filepath = watch_descriptors.get(event.wd, "Unknown")
                    
                    if event.mask & flags.MODIFY:
                        alert = f"🔴 REAL-TIME ALERT: File modified - {filepath}"
                        self.hids_core.add_alert("Real-time Monitor", alert)
                    
                    elif event.mask & flags.DELETE:
                        alert = f"🔴 REAL-TIME ALERT: File deleted - {filepath}"
                        self.hids_core.add_alert("Real-time Monitor", alert)
                    
                    elif event.mask & flags.CREATE:
                        alert = f"🔴 REAL-TIME ALERT: File created - {filepath}"
                        self.hids_core.add_alert("Real-time Monitor", alert)
        
        except Exception as e:
            self.hids_core.add_alert("Real-time Monitor", f"Monitoring error: {str(e)}")
        finally:
            if self.inotify:
                self.inotify.close()
    
    def is_monitoring(self):
        """Check if monitoring is active"""
        return self.monitoring
