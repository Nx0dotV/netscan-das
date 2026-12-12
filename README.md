# NetScan Pro — Interactive TCP Service Scanner

A beginner-friendly Streamlit dashboard that checks TCP connectivity for six
common services on one target: SSH (22), Telnet (23), SMTP (25), HTTP (80),
RDP (3389), and VNC (5900).

## Requirements
- Python 3.10 or newer
- Permission to scan the target

## Run locally

```bash
python -m venv .venv
```

Activate the environment:

**Windows PowerShell**
```powershell
.venv\Scripts\Activate.ps1
```

**Linux / macOS**
```bash
source .venv/bin/activate
```

Install and launch:

```bash
python -m pip install -r requirements.txt
streamlit run app.py
```

Streamlit will open the dashboard in your browser. The default target is
`127.0.0.1`, all six services are selected, and the timeout is 3 seconds.

## Tests

```bash
python -m unittest discover -s tests -v
```

## What the statuses mean
- **OPEN**: the TCP connection was accepted.
- **CLOSED**: the connection was refused or reset.
- **NO RESPONSE**: the attempt timed out; this is inconclusive.
- **ERROR**: another socket/operating-system error occurred.

This is a TCP connectivity checker, not a vulnerability scanner. An open port
does not prove a service is secure, vulnerable, or correctly configured.

## Safety
Only scan devices and networks you own or have explicit permission to test.
The app checks one target and a fixed list of six TCP ports; it does not perform
subnet discovery, exploitation, authentication attempts, or stealth scanning.


## Deployment note
The scan runs from the machine hosting the app. Do not expose it publicly: anyone
with access could use your server to probe other hosts or internal networks.
