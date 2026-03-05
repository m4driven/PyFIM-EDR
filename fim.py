#!/usr/bin/env python3
"""
PyFIM-EDR: Real-time Threat Detection & Response
---------------------------------------------------
A Python-based Endpoint Detection and Response (EDR) tool.
Features:
- Real-time Kernel Monitoring (Watchdog)
- HMAC-SHA256 Integrity Verification (Anti-Spoofing)
- Heuristic Analysis (Shannon Entropy) to detect Ransomware
- Threat Intelligence (VirusTotal API)
- Automated Quarantine (Active Response)
- JSON Logging & Discord Alerting

Author: [ m4driven ]
License: MIT
"""

import sys
import time
import os
import json
import hashlib
import hmac
import math
import logging
import shutil
from datetime import datetime
from collections import Counter

# --- DEPENDENCIES CHECK ---
try:
    import requests
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("[-] Critical Error: Missing dependencies.")
    print("[-] Please run: pip install requests watchdog")
    sys.exit(1)

# --- CONFIGURATION ---
# Secrets are loaded from Environment Variables for security
DISCORD_WEBHOOK_URL = os.getenv("FIM_WEBHOOK", "")
SECRET_KEY = os.getenv("FIM_SECRET", "DefaultInsecureKeyForTesting").encode()
VT_API_KEY = os.getenv("VT_API_KEY", "")

# Paths & Constants
BASELINE_FILE = "baseline.json"
MONITOR_DIR = "./Files"
QUARANTINE_DIR = "./Quarantine"
LOG_FILE = "fim_events.json"
ENTROPY_THRESHOLD = 7.5

# Logging Setup
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)


# --- MATH & CRYPTO ENGINES ---

def calculate_hmac(filepath):
    """Calculates HMAC-SHA256. Returns None if file is inaccessible."""
    try:
        if not os.path.exists(filepath) or os.path.isdir(filepath): return None
        file_hmac = hmac.new(SECRET_KEY, digestmod=hashlib.sha256)
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                file_hmac.update(chunk)
        return file_hmac.hexdigest()
    except (PermissionError, OSError):
        return None


def calculate_entropy(filepath):
    """Calculates Shannon Entropy (0.0 to 8.0)."""
    try:
        if not os.path.exists(filepath): return 0
        with open(filepath, "rb") as f:
            data = f.read(16384)  # Analyze first 16KB
        if not data: return 0
        entropy = 0
        for count in Counter(data).values():
            p_x = count / len(data)
            entropy -= p_x * math.log2(p_x)
        return entropy
    except:
        return 0


def check_virustotal(file_hash):
    """Queries VirusTotal API. Returns detection count (Int)."""
    if not VT_API_KEY: return 0
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=5)
        if response.status_code == 200:
            stats = response.json()['data']['attributes']['last_analysis_stats']
            return stats['malicious']
    except Exception as e:
        logging.error(f"VirusTotal API Error: {e}")
    return 0


def quarantine_file(filepath):
    """Moves malicious file to Quarantine folder."""
    if not os.path.exists(QUARANTINE_DIR): os.makedirs(QUARANTINE_DIR)
    filename = os.path.basename(filepath)
    dest_path = os.path.join(QUARANTINE_DIR, filename + ".infected")
    try:
        shutil.move(filepath, dest_path)
        logging.info(f"🛡️ THREAT NEUTRALIZED: Moved to {dest_path}")
        return dest_path
    except Exception as e:
        logging.error(f"Quarantine Failed: {e}")
        return None


# --- ALERTING ---

def send_alert(event_type, filepath, details, risk_score="LOW"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 1. JSON Log
    log_entry = {
        "timestamp": timestamp, "event": event_type, "risk": risk_score,
        "file": filepath, "details": details
    }
    try:
        with open(LOG_FILE, "a") as f:
            json.dump(log_entry, f); f.write("\n")
    except:
        pass

    # 2. Console Log
    icon = "☢️" if risk_score == "CRITICAL" else ("🚨" if risk_score == "HIGH" else "ℹ️")
    logging.warning(f"{icon} [{risk_score}] {event_type}: {filepath}")

    # 3. Discord Notification
    if DISCORD_WEBHOOK_URL:
        color = 15158332 if risk_score in ["HIGH", "CRITICAL"] else 3447003
        payload = {
            "embeds": [{
                "title": f"{icon} PyFIM Alert: {event_type}",
                "description": f"**File:** `{filepath}`\n**Details:** {details}",
                "color": color,
                "footer": {"text": f"Risk: {risk_score} • {timestamp}"}
            }]
        }
        try:
            requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=3)
        except:
            pass


# --- EVENT HANDLER (CORE LOGIC) ---

class EDREventHandler(FileSystemEventHandler):
    def __init__(self, baseline):
        self.baseline = baseline

    def _get_stable_hash(self, filepath):
        """Retries reading the file to handle lock conditions (Antivirus/Editor)."""
        for _ in range(3):
            h = calculate_hmac(filepath)
            if h: return h
            time.sleep(1)
        return None

    def process_file(self, filepath, event_type):
        # Ignore temporary files
        if filepath.endswith(('~', '.tmp', '.swp')): return

        # Stable Read
        file_hash = self._get_stable_hash(filepath)
        if not file_hash: return  # File locked or deleted

        entropy = calculate_entropy(filepath)

        # VirusTotal Check (Standard SHA256)
        vt_score = 0
        if VT_API_KEY:
            try:
                sha256 = hashlib.sha256()
                with open(filepath, "rb") as f:
                    sha256.update(f.read())
                vt_score = check_virustotal(sha256.hexdigest())
            except:
                pass

        # Risk Engine
        risk = "INFO"
        details = f"Entropy: {entropy:.2f} | VT: {vt_score}/70"

        if vt_score > 0:
            risk = "CRITICAL"
            details = f"MALWARE DETECTED (VT: {vt_score})"
            quarantine_path = quarantine_file(filepath)
            if quarantine_path: details += " [Quarantined]"

        elif entropy > ENTROPY_THRESHOLD:
            risk = "HIGH"
            details = "RANSOMWARE SUSPECTED (High Entropy)"

        # Alert
        send_alert(event_type, filepath, details, risk)

        # Update baseline if file still exists (not quarantined)
        if file_hash and os.path.exists(filepath):
            self.baseline[filepath] = file_hash

    def on_created(self, event):
        if not event.is_directory:
            time.sleep(0.5)  # Allow write to finish
            self.process_file(event.src_path, "CREATED")

    def on_modified(self, event):
        if not event.is_directory and event.src_path in self.baseline:
            current_hash = self._get_stable_hash(event.src_path)
            if current_hash and current_hash != self.baseline[event.src_path]:
                self.process_file(event.src_path, "MODIFIED")

    def on_deleted(self, event):
        if not event.is_directory and event.src_path in self.baseline:
            send_alert("DELETED", event.src_path, "File removed", "MEDIUM")
            del self.baseline[event.src_path]


# --- MAIN ---

def load_baseline():
    if os.path.exists(BASELINE_FILE):
        try:
            return json.load(open(BASELINE_FILE))
        except:
            pass
    return {}


if __name__ == "__main__":
    print(f"\n🛡️  PyFIM-EDR Active | PID: {os.getpid()}")
    print(f"[*] Threat Intel: {'ENABLED' if VT_API_KEY else 'DISABLED (No Key)'}")

    if not os.path.exists(MONITOR_DIR): os.makedirs(MONITOR_DIR)

    baseline = load_baseline()
    observer = Observer()
    observer.schedule(EDREventHandler(baseline), path=MONITOR_DIR, recursive=True)

    observer.start()
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        with open(BASELINE_FILE, "w") as f:
            json.dump(baseline, f, indent=4)
        logging.info("[+] Baseline saved. Exiting.")
    observer.join()