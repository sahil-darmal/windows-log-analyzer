import re
import tkinter as tk
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from tkinter import filedialog

from Evtx.Evtx import Evtx

LOGON_TYPES = {
    "2": "Interactive (local keyboard)",
    "3": "Network",
    "5": "Service",
    "7": "Unlock",
    "10": "Remote Desktop Connection (RDP)",
}

REASONS = {
    "0xc000006a": "Wrong password",
    "0xc0000064": "Username does not exist",
    "0xc0000072": "Account disabled",
    "0xc0000234": "Account locked out",
    "0xc0000071": "Password expired",
    "0xc0000193": "Account expired",
    "0xc0000070": "Not allowed from this workstation",
    "0xc000006f": "Login outside allowed hours",
    "0xc000006d": "Logon failed (generic, no specific reason)",
}

IMPORTANT_EVENTS = {
    "1102": ("HIGH", "Audit log cleared"),
    "4719": ("HIGH", "Audit policy changed"),
    "4720": ("HIGH", "User account created"),
    "4732": ("HIGH", "User added to local group"),
    "4697": ("HIGH", "Service installed"),
    "4722": ("MEDIUM", "User account enabled"),
    "4724": ("MEDIUM", "Password reset attempted"),
    "4725": ("MEDIUM", "User account disabled"),
    "4726": ("MEDIUM", "User account deleted"),
    "4740": ("MEDIUM", "Account locked out"),
    "4698": ("MEDIUM", "Scheduled task created"),
    "4616": ("MEDIUM", "System time changed"),
}

KNOWN_ACCOUNTS = {"CodexSandboxOffline", "CodexSandboxOnline", "CodexSandboxUsers"}

WINDOW = timedelta(minutes=5)
THRESHOLD = 5
LOCAL_IPS = {"127.0.0.1", "::1"}
IGNORE_LOCAL = True


def choose_log_file():
    root = tk.Tk()
    root.withdraw()
    log_path = filedialog.askopenfilename(
        title="Select Windows Security log",
        filetypes=[("EVTX files", "*.evtx")]
    )
    root.destroy()

    if not log_path:
        print("No file selected. Exiting.")
        raise SystemExit

    return log_path


def read_log_file(log_path):
    failed_logins = []
    no_ip_logins = []
    important_events = []
    reasons = Counter()

    with Evtx(log_path) as log:
        for record in log.records():
            xml = record.xml()
            event_id = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml)

            # Part A: important events
            if event_id and event_id.group(1) in IMPORTANT_EVENTS:
                eid = event_id.group(1)
                t = re.search(r'SystemTime="(.*?)"', xml)
                who = (
                    re.search(r'<Data Name="SubjectUserName">(.*?)</Data>', xml)
                    or re.search(r'<SubjectUserName>(.*?)</SubjectUserName>', xml)
                )
                target = re.search(r'<Data Name="TargetUserName">(.*?)</Data>', xml)
                member = re.search(r'<Data Name="MemberName">(.*?)</Data>', xml)
                member_sid = re.search(r'<Data Name="MemberSid">(.*?)</Data>', xml)
                member_name = (
                    member.group(1)
                    if member and member.group(1) != "-"
                    else member_sid.group(1) if member_sid else "-"
                )
                important_events.append((
                    t.group(1) if t else "?",
                    eid,
                    who.group(1) if who else "?",
                    target.group(1) if target else "-",
                    member_name,
                ))

            # Part B: failed logins
            if event_id and event_id.group(1) == "4625":
                ip = re.search(r'<Data Name="IpAddress">(.*?)</Data>', xml)
                user = re.search(r'<Data Name="TargetUserName">(.*?)</Data>', xml)
                time = re.search(r'SystemTime="(.*?)"', xml)
                logon_type = re.search(r'<Data Name="LogonType">(\d+)</Data>', xml)
                workstation = re.search(r'<Data Name="WorkstationName">(.*?)</Data>', xml)
                sub_status = re.search(r'<Data Name="SubStatus">(.*?)</Data>', xml)
                status = re.search(r'<Data Name="Status">(.*?)</Data>', xml)

                sub_code = sub_status.group(1).lower() if sub_status else "?"
                status_code = status.group(1).lower() if status else "?"

                code = sub_code if sub_code not in ("0x0", "?") else status_code
                reason = REASONS.get(code, f"Other ({code})")

                if ip and user and time:
                    failed_logins.append((ip.group(1), user.group(1), time.group(1)))
                    reasons[reason] += 1
                    if ip.group(1) == "-":
                        no_ip_logins.append((
                            time.group(1),
                            user.group(1),
                            logon_type.group(1) if logon_type else "?",
                            workstation.group(1) if workstation else "?",
                            reason,
                        ))

    return failed_logins, no_ip_logins, important_events, reasons


def format_span(span):
    seconds = int(span.total_seconds())
    if seconds < 60:
        return f"{seconds} seconds"
    return f"{seconds // 60} min {seconds % 60} sec"


def print_section(title):
    print(f"\n{'=' * 60}")
    print(title)
    print(f"{'=' * 60}")


def analyze_ip_attempts(failed_logins, no_ip_logins):
    print_section("IP ACTIVITY AND BRUTE-FORCE CHECK")
    print(f"Unknown IP (no IP recorded): {len(no_ip_logins)} failed attempts")

    by_ip = defaultdict(list)
    for ip, user, time in failed_logins:
        if ip == "-":
            continue
        if IGNORE_LOCAL and ip in LOCAL_IPS:
            continue
        by_ip[ip].append((datetime.fromisoformat(time), user))

    alerts = []
    if not by_ip:
        print("No known source IPs to analyze.")
    for ip, events in sorted(by_ip.items(), key=lambda x: len(x[1]), reverse=True):
        print(f"{ip} : {len(events)} failed attempts")
        events.sort()
        for i in range(len(events)):
            count = 1
            users = {events[i][1]}
            last = events[i][0]
            for j in range(i + 1, len(events)):
                if events[j][0] - events[i][0] <= WINDOW:
                    count += 1
                    users.add(events[j][1])
                    last = events[j][0]
                else:
                    break
            if count >= THRESHOLD:
                span = last - events[i][0]
                message = (
                    f"Alert : Possible Brute Force from {ip}, "
                    f"user(s): {', '.join(users)}, {count} failures "
                    f"within {format_span(span)} (from {events[i][0]})"
                )
                print(message)
                alerts.append(message)
                break
    return alerts


def print_login_summary(failed_logins, no_ip_logins, reasons):
    print_section("FAILED-LOGIN SUMMARY")
    print(f"Total failed login attempts: {len(failed_logins)}")

    by_user = Counter()
    for ip, user, time in failed_logins:
        by_user[user] += 1

    print("\nMost targeted accounts:")
    for user, count in by_user.most_common():
        print(f"{user} : {count} failed attempts")

    print_section("FAILED LOGINS WITH NO RECORDED IP")
    if not no_ip_logins:
        print("None found.")
    for time, user, ltype, ws, reason in no_ip_logins:
        logon_description = LOGON_TYPES.get(ltype, "Other")
        print(
            f"Time: {time}\n"
            f"  Account: {user} | Logon type: {ltype} ({logon_description})\n"
            f"  Workstation: {ws} | Reason: {reason}\n"
        )

    print_section("FAILURE REASONS")
    for reason, count in reasons.most_common():
        print(f"{reason} : {count}")


def print_important_events(important_events):
    print_section("IMPORTANT SECURITY EVENTS")
    if important_events:
        for t, eid, who, target, member in sorted(important_events):
            level, desc = IMPORTANT_EVENTS[eid]
            accounts_to_check = [target, member] if eid == "4732" else [target]
            note = " (known / expected)" if any(a in KNOWN_ACCOUNTS for a in accounts_to_check) else ""
            print(f"{t} | [{level}] Event {eid}: {desc}")
            print(f"  Actor: {who} | Target: {target}{note}")
            if eid == "4732":
                print(f"  Added member: {member}")
    else:
        print("None found.")


def save_alerts(alerts):
    with open("alerts.txt", "w", encoding="utf-8") as file:
        if alerts:
            for alert in alerts:
                file.write(alert + "\n")
        else:
            file.write("No Alerts Found. \n")
    print(f"Saved {len(alerts)} brute-force alert(s) to alerts.txt")


def main():
    log_path = choose_log_file()
    failed_logins, no_ip_logins, important_events, reasons = read_log_file(log_path)
    print("\nWINDOWS SECURITY LOG ANALYZER")
    print(f"Analyzed file: {log_path}")
    alerts = analyze_ip_attempts(failed_logins, no_ip_logins)

    print_login_summary(failed_logins, no_ip_logins, reasons)
    print_important_events(important_events)
    save_alerts(alerts)


if __name__ == "__main__":
    main()
