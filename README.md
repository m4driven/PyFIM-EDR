# PyFIM-EDR: Real-time Threat Detection & Response

> A lightweight Endpoint Detection and Response (EDR) tool built in Python.

**PyFIM-EDR** combines File Integrity Monitoring (FIM) with Threat Intelligence to detect, analyze, and neutralize malware in real-time. It uses cryptographic hashing for integrity, Shannon Entropy for heuristics, and the VirusTotal API for confirmation.

---

## Features

* **Real-time Monitoring:** Uses the OS kernel (via `watchdog`) to detect file creation and modifications instantly.
* **Integrity Verification:** Calculates HMAC-SHA256 hashes to detect unauthorized tampering.
* **Heuristic Analysis:** Calculates **Shannon Entropy** to detect potential ransomware (high entropy = packed/encrypted data).
* **Threat Intelligence:** Automatically queries the **VirusTotal API** to check file reputation.
* **Active Response:** Automatically moves confirmed threats to a secure `Quarantine/` folder.
* **Alerting:** Sends real-time alerts to **Discord** and logs events locally in JSON.

---

## Installation

1. **Clone the repository:**
```bash
git clone https://github.com/m4driven/PyFIM-EDR.git
cd PyFIM-EDR

```


2. **Install dependencies:**
```bash
pip install -r requirements.txt

```



---

## Configuration

For security reasons, this tool uses **Environment Variables** to handle secrets. You must set them before running the script.

### Windows (PowerShell)

```powershell
$env:FIM_SECRET = "MySuperSecretHashKey"
$env:VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"
$env:FIM_WEBHOOK = "YOUR_DISCORD_WEBHOOK_URL"

```

### Linux / macOS

```bash
export FIM_SECRET="MySuperSecretHashKey"
export VT_API_KEY="YOUR_VIRUSTOTAL_API_KEY"
export FIM_WEBHOOK="YOUR_DISCORD_WEBHOOK_URL"

```

---

## Usage

Run the tool with Python 3:

```bash
python fim.py

```

The script will automatically create a `./Files` directory to monitor.

**Test scenarios:**

1. Drop a safe file -> **INFO Alert**.
2. Drop a malicious file (e.g., EICAR test file) -> **CRITICAL Alert + Auto-Quarantine**.

---

## Disclaimer

This tool is for **educational purposes only**. It is designed to demonstrate EDR concepts (hashing, API integration, automated response). Do not use it as a replacement for a commercial antivirus solution.

## License

MIT License
