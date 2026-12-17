# Windows Log Analyzer

A Python tool that reads an exported Windows Security log (`.evtx`) and reports failed logins, possible brute-force attempts and other important security events.

## Features

- Brute-force alert: 5 or more failed logins (Event ID 4625) from one IP within 5 minutes
- Failed-login count per IP and per account
- Details of failed logins with no recorded IP (logon type, workstation, reason)
- Failure reasons taken from the SubStatus / Status codes
- HIGH and MEDIUM priority events, such as audit log cleared (1102), user account created (4720) and scheduled task created (4698)
- Saves brute-force alerts to `alerts.txt`

## Requirements

- Python 3.7 or later
- `python-evtx`
- Tkinter (included with the standard Python installer on Windows)

## How to run

1. Install the library:

   ```
   pip install -r requirements.txt
   ```

2. Export your Security log: open Event Viewer, go to Windows Logs > Security, choose "Save All Events As" and save it as `.evtx`.

3. Run the script and select the `.evtx` file:

   ```
   python log_analyzer.py
   ```

## Limitations

- Failed logins with no IP are listed but not included in the brute-force check
- Local IPs (127.0.0.1, ::1) are ignored by default (`IGNORE_LOCAL`)
- `KNOWN_ACCOUNTS` holds accounts expected on my own PC, so change it for yours

## Note

Do not upload real `.evtx` files or `alerts.txt` to a public place. They can contain usernames and IP addresses.
