#!/usr/bin/env python3
"""
LeaveLine Activity Log Anomaly Detector (Day 12 - Part A)
Narmada Polymers HR Leave System - Group 4 (Chaitanya, Hanshika, Vrishank)

Detects 5 security anomaly patterns in JSON-lines activity logs:
  1. Brute Force (Single Account): >= 5 failed logins for the same username in 5 min
  2. Credential Stuffing: >= 5 distinct usernames failing login from one IP in 5 min
  3. Off-Hours / Unfamiliar-IP Login: Successful login between 22:00-07:00 from unseen IP
  4. API Record Scraping (Enumeration): >= 8 distinct IDs queried under /api/v1/ in 5 min
  5. [Custom Rule] Access-Denied / Lockout Probing: >= 5 HTTP 401/403/429 responses in 5 min

Standard Library Only: argparse, json, os, re, sys, collections, datetime
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta

API_ID_RE = re.compile(r"^(/api/v1/[a-zA-Z0-9_]+/)(\d+)$")


def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str)


def load_events(log_path: str):
    if not os.path.exists(log_path):
        raise FileNotFoundError(f"Log file not found: {log_path}")
    events = []
    with open(log_path, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                ev = json.loads(raw)
                ev["_dt"] = parse_ts(ev["ts"])
                ev["_line"] = line_no
                events.append(ev)
            except (json.JSONDecodeError, KeyError, ValueError):
                continue
    events.sort(key=lambda e: e["_dt"])
    return events


def detect_anomalies(events, window_minutes: int = 5):
    window = timedelta(minutes=window_minutes)
    alerts = []

    # Trackers for sliding windows
    fail_by_user = defaultdict(deque)       # username -> deque[(dt, ip)]
    fail_by_ip = defaultdict(deque)         # ip -> deque[(dt, username)]
    api_by_actor = defaultdict(deque)       # actor (ip|uid) -> deque[(dt, target_id, path, status)]
    denied_by_actor = defaultdict(deque)    # actor (ip|uid) -> deque[(dt, path, status)]

    # Track known IPs per username for off-hours/unfamiliar IP detection
    seen_ips_for_user = defaultdict(set)

    # Deduplication flags so one sustained burst produces one clear alert per window
    alerted_bf = set()
    alerted_cs = set()
    alerted_scrape = set()
    alerted_denied = set()

    for ev in events:
        dt = ev["_dt"]
        ip = ev.get("ip") or "unknown"
        uid = ev.get("user_id")
        actor = f"user_id={uid} ({ip})" if uid is not None else f"ip={ip}"
        event_type = ev.get("event", "request")
        status = ev.get("status", 200)
        path = ev.get("path", "")

        # ------------------------------------------------------------------
        # Login Events: Rules 1, 2, 3
        # ------------------------------------------------------------------
        if event_type == "login":
            uname = ev.get("username") or "<empty>"
            result = ev.get("result", "")

            if result in ("failure", "locked"):
                # Rule 1: Brute Force on one account
                q_u = fail_by_user[uname]
                q_u.append((dt, ip))
                while q_u and dt - q_u[0][0] > window:
                    q_u.popleft()
                if len(q_u) >= 5:
                    bucket = (uname, dt.strftime("%Y-%m-%dT%H"))
                    if bucket not in alerted_bf:
                        alerted_bf.add(bucket)
                        ips = sorted({x[1] for x in q_u})
                        alerts.append({
                            "rule": "RULE-1: Brute Force (Single Account)",
                            "severity": "HIGH",
                            "ts": ev["ts"],
                            "actor": ", ".join(ips),
                            "target": f"username={uname}",
                            "count": len(q_u),
                            "detail": f"{len(q_u)} failed logins for '{uname}' within {window_minutes}m from {', '.join(ips)}",
                        })

                # Rule 2: Credential Stuffing (one IP, many usernames)
                q_ip = fail_by_ip[ip]
                q_ip.append((dt, uname))
                while q_ip and dt - q_ip[0][0] > window:
                    q_ip.popleft()
                distinct_users = {x[1] for x in q_ip}
                if len(distinct_users) >= 5:
                    bucket = (ip, dt.strftime("%Y-%m-%dT%H"))
                    if bucket not in alerted_cs:
                        alerted_cs.add(bucket)
                        alerts.append({
                            "rule": "RULE-2: Credential Stuffing (One IP, Many Users)",
                            "severity": "HIGH",
                            "ts": ev["ts"],
                            "actor": ip,
                            "target": f"{len(distinct_users)} distinct usernames",
                            "count": len(q_ip),
                            "detail": f"IP {ip} failed login across {len(distinct_users)} distinct usernames ({len(q_ip)} attempts) within {window_minutes}m",
                        })

            elif result == "success":
                # Rule 3: Off-hours login (22:00 - 06:59) from a never-seen IP
                is_off_hours = (dt.hour < 7 or dt.hour >= 22)
                is_new_ip = ip not in seen_ips_for_user[uname]
                if is_off_hours and is_new_ip:
                    alerts.append({
                        "rule": "RULE-3: Off-Hours Login from Unfamiliar IP",
                        "severity": "MEDIUM",
                        "ts": ev["ts"],
                        "actor": ip,
                        "target": f"username={uname}",
                        "count": 1,
                        "detail": f"Successful login for '{uname}' at {dt.strftime('%H:%M:%S')} from never-seen IP {ip}",
                    })
                seen_ips_for_user[uname].add(ip)

        # ------------------------------------------------------------------
        # Rule 4: API Record Scraping / Enumeration
        # ------------------------------------------------------------------
        m = API_ID_RE.match(path)
        if m:
            prefix, rec_id = m.group(1), m.group(2)
            q_api = api_by_actor[(actor, prefix)]
            q_api.append((dt, rec_id, status))
            while q_api and dt - q_api[0][0] > window:
                q_api.popleft()
            distinct_ids = {x[1] for x in q_api}
            if len(distinct_ids) >= 8:
                bucket = (actor, prefix, dt.strftime("%Y-%m-%dT%H"))
                if bucket not in alerted_scrape:
                    alerted_scrape.add(bucket)
                    not_found = sum(1 for x in q_api if x[2] == 404)
                    alerts.append({
                        "rule": "RULE-4: API Record Scraping / Enumeration",
                        "severity": "HIGH",
                        "ts": ev["ts"],
                        "actor": actor,
                        "target": f"{prefix}*",
                        "count": len(distinct_ids),
                        "detail": f"{actor} queried {len(distinct_ids)} distinct IDs under {prefix} within {window_minutes}m ({not_found} returned 404)",
                    })

        # ------------------------------------------------------------------
        # Rule 5 (Custom LeaveLine Rule): Access-Denied / Lockout Probing
        # ------------------------------------------------------------------
        if status in (401, 403, 429):
            q_den = denied_by_actor[actor]
            q_den.append((dt, path, status))
            while q_den and dt - q_den[0][0] > window:
                q_den.popleft()
            if len(q_den) >= 5:
                bucket = (actor, dt.strftime("%Y-%m-%dT%H"))
                if bucket not in alerted_denied:
                    alerted_denied.add(bucket)
                    paths = sorted({x[1] for x in q_den})
                    codes = sorted({str(x[2]) for x in q_den})
                    alerts.append({
                        "rule": "RULE-5 (Custom): Access-Denied / Lockout Probing",
                        "severity": "MEDIUM",
                        "ts": ev["ts"],
                        "actor": actor,
                        "target": ", ".join(paths[:5]),
                        "count": len(q_den),
                        "detail": f"{actor} triggered {len(q_den)} HTTP {'/'.join(codes)} responses on {', '.join(paths[:4])} within {window_minutes}m",
                    })

    # Post-pass: enrich counts to show total burst size for Rule 1, 2, 4, 5
    return alerts


def main():
    parser = argparse.ArgumentParser(
        description="LeaveLine Activity Log Anomaly Detector (Day 12 - Part A)"
    )
    parser.add_argument(
        "--log",
        default="logs/sample_activity.log",
        help="Path to JSON-lines activity log (default: logs/sample_activity.log)",
    )
    parser.add_argument(
        "--window",
        type=int,
        default=5,
        help="Sliding time window in minutes (default: 5)",
    )
    parser.add_argument(
        "-o", "--output-json",
        default=None,
        help="Optional path to write JSON alert report",
    )
    args = parser.parse_args()

    try:
        events = load_events(args.log)
    except FileNotFoundError as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(2)

    alerts = detect_anomalies(events, window_minutes=args.window)

    print("\n" + "=" * 80)
    print(" LEAVELINE ACTIVITY LOG ANOMALY DETECTOR (DAY 12 - PART A)")
    print(" Narmada Polymers HR Leave System | Group 4")
    print("=" * 80)
    print(f"Log File:       {os.path.abspath(args.log)}")
    print(f"Events Scanned: {len(events)}")
    print(f"Window Size:    {args.window} minute(s)")
    print(f"Alerts Found:   {len(alerts)}")
    print("-" * 80)

    if alerts:
        for i, a in enumerate(alerts, start=1):
            print(f"[{i}] [{a['severity']}] {a['rule']}")
            print(f"    Time:   {a['ts']}")
            print(f"    Actor:  {a['actor']}")
            print(f"    Target: {a['target']}")
            print(f"    Detail: {a['detail']}")
            print("-" * 80)
    else:
        print(" [CLEAN] No suspicious patterns detected.")
        print("-" * 80)

    if args.output_json:
        os.makedirs(os.path.dirname(os.path.abspath(args.output_json)), exist_ok=True)
        with open(args.output_json, "w", encoding="utf-8") as fh:
            json.dump({
                "log_file": args.log,
                "events_scanned": len(events),
                "alerts_count": len(alerts),
                "alerts": alerts,
            }, fh, indent=2)
        print(f"[+] JSON report saved to: {args.output_json}")

    sys.exit(1 if alerts else 0)


if __name__ == "__main__":
    main()
