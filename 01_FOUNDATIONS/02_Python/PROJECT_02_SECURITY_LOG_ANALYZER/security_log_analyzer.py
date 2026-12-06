
import ipaddress
import sys
import unicodedata
from collections import defaultdict, deque
from datetime import datetime, timedelta


# ==================================================
# CONFIGURATION
# ==================================================

DEFAULT_LOG_FILE = "malformed_logs_test.txt"

FAILED_LOGIN_THRESHOLD = 3
TARGETED_ACCOUNT_THRESHOLD = 3
FAILED_LOGIN_WINDOW_MINUTES = 10

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
DANGEROUS_BIDI_CONTROLS = {
    "\u061C",  # ARABIC LETTER MARK
    "\u200E",  # LEFT-TO-RIGHT MARK
    "\u200F",  # RIGHT-TO-LEFT MARK
    "\u202A",  # LEFT-TO-RIGHT EMBEDDING
    "\u202B",  # RIGHT-TO-LEFT EMBEDDING
    "\u202C",  # POP DIRECTIONAL FORMATTING
    "\u202D",  # LEFT-TO-RIGHT OVERRIDE
    "\u202E",  # RIGHT-TO-LEFT OVERRIDE
    "\u2066",  # LEFT-TO-RIGHT ISOLATE
    "\u2067",  # RIGHT-TO-LEFT ISOLATE
    "\u2068",  # FIRST STRONG ISOLATE
    "\u2069",  # POP DIRECTIONAL ISOLATE
}

# ==================================================
# HELPER FUNCTIONS
# ==================================================

def parse_timestamp(value):
    """Convert a timestamp string to datetime when necessary."""

    if isinstance(value, datetime):
        return value

    return datetime.strptime(value, TIMESTAMP_FORMAT)


def contains_control_character(value):
    """
    Return True if a string contains standard control
    characters or dangerous Unicode bidirectional controls.

    Legitimate formatting characters such as ZERO WIDTH
    JOINER (U+200D) remain permitted.
    """

    return any(
        unicodedata.category(character) == "Cc"
        or character in DANGEROUS_BIDI_CONTROLS
        for character in value
    )

# ==================================================
# FUNCTION 1: PROCESS LOG FILES
# ==================================================

def process_logs(log_file_path):
    valid_events = []
    invalid_records = []

    with open(log_file_path, "r", encoding="utf-8") as log_file:

        for line_number, line in enumerate(log_file, start=1):

            line = line.strip()

            if not line:
                continue

            try:
                parts = line.split("|")

                if len(parts) != 4:
                    raise ValueError("Incorrect number of fields")

                timestamp_text = parts[0].strip()
                user_field = parts[1].strip()
                event_field = parts[2].strip()
                ip_field = parts[3].strip()

                if not user_field.startswith("user="):
                    raise ValueError("Invalid username field")

                if not event_field.startswith("event="):
                    raise ValueError("Invalid event field")

                if not ip_field.startswith("ip="):
                    raise ValueError("Invalid IP address field")

                username = user_field[len("user="):]
                event_type = event_field[len("event="):]
                ip_text = ip_field[len("ip="):]

                if not username:
                    raise ValueError("Missing username")

                if contains_control_character(username):
                    raise ValueError(
                        "Username contains a control character"
                    )

                timestamp = datetime.strptime(
                    timestamp_text,
                    TIMESTAMP_FORMAT
                )

                if event_type not in (
                    "login_success",
                    "login_failed"
                ):
                    raise ValueError("Invalid event type")

                if not ip_text:
                    raise ValueError("Missing IP address")

                # Normalize IPv4 and IPv6 addresses.
                normalized_ip = str(
                    ipaddress.ip_address(ip_text)
                )

                valid_events.append({
                    "timestamp": timestamp,
                    "username": username,
                    "event": event_type,
                    "ip": normalized_ip
                })

            except (ValueError, IndexError) as error:
                invalid_records.append(
                    (line_number, str(error))
                )

    return valid_events, invalid_records


# ==================================================
# FUNCTION 2: ANALYZE EVENTS
# ==================================================

def analyze_events(valid_events, invalid_records):

    # ----------------------------------------------
    # HISTORICAL INVESTIGATION STATISTICS
    # ----------------------------------------------

    successful_logins = 0
    failed_logins = 0

    failed_attempts_by_user = defaultdict(int)
    failed_attempts_by_ip = defaultdict(int)

    accounts_targeted_by_ip = defaultdict(set)

    successful_after_failures = {}
    successful_after_failures_history = []

    # ----------------------------------------------
    # ROLLING DETECTION HISTORIES
    # ----------------------------------------------

    failed_login_history_by_user = defaultdict(deque)
    failed_login_history_by_ip = defaultdict(deque)

    password_spraying_history_by_ip = defaultdict(deque)

    failed_login_alerts_by_user = []
    failed_login_alerts_by_ip = []
    password_spraying_alerts_by_ip = []

    window = timedelta(
        minutes=FAILED_LOGIN_WINDOW_MINUTES
    )

    # Stable sorting preserves input order for identical timestamps.
    ordered_events = sorted(
        valid_events,
        key=lambda event: parse_timestamp(event["timestamp"])
    )

    # ----------------------------------------------
    # PROCESS EVENTS CHRONOLOGICALLY
    # ----------------------------------------------

    for event in ordered_events:

        original_timestamp = event["timestamp"]
        timestamp = parse_timestamp(original_timestamp)

        username = event["username"]
        event_type = event["event"]

        ip_address = event["ip"]


        # ------------------------------------------
        # SUCCESSFUL LOGIN
        # ------------------------------------------

        if event_type == "login_success":

            successful_logins += 1

            user_history = failed_login_history_by_user[username]

            while (
                user_history
                and timestamp - user_history[0] > window
            ):
                user_history.popleft()

            if len(user_history) >= FAILED_LOGIN_THRESHOLD:

                details = {
                    "username": username,
                    "failures": len(user_history),
                    "timestamp": original_timestamp,
                    "ip": ip_address
                }

                successful_after_failures[username] = {
                    "failures": details["failures"],
                    "timestamp": original_timestamp,
                    "ip": ip_address
                }

                successful_after_failures_history.append(details)

            continue

        # ------------------------------------------
        # FAILED LOGIN
        # ------------------------------------------

        if event_type != "login_failed":
            continue

        failed_logins += 1

        failed_attempts_by_user[username] += 1
        failed_attempts_by_ip[ip_address] += 1

        accounts_targeted_by_ip[ip_address].add(username)

        # ------------------------------------------
        # DETECTION RULE 001
        # THREE FAILED LOGINS AGAINST ONE USER
        # WITHIN TEN MINUTES
        # ------------------------------------------

        user_history = failed_login_history_by_user[username]

        while (
            user_history
            and timestamp - user_history[0] > window
        ):
            user_history.popleft()

        previous_user_count = len(user_history)

        user_history.append(timestamp)

        current_user_count = len(user_history)

        if (
            previous_user_count < FAILED_LOGIN_THRESHOLD
            and current_user_count >= FAILED_LOGIN_THRESHOLD
        ):
            failed_login_alerts_by_user.append({
                "username": username,
                "failures": current_user_count,
                "timestamp": original_timestamp,
                "ip": ip_address
            })

        # ------------------------------------------
        # DETECTION RULE 002
        # THREE FAILED LOGINS FROM ONE IP
        # WITHIN TEN MINUTES
        # ------------------------------------------

        ip_history = failed_login_history_by_ip[ip_address]

        while (
            ip_history
            and timestamp - ip_history[0] > window
        ):
            ip_history.popleft()

        previous_ip_count = len(ip_history)

        ip_history.append(timestamp)

        current_ip_count = len(ip_history)

        if (
            previous_ip_count < FAILED_LOGIN_THRESHOLD
            and current_ip_count >= FAILED_LOGIN_THRESHOLD
        ):
            failed_login_alerts_by_ip.append({
                "ip": ip_address,
                "failures": current_ip_count,
                "timestamp": original_timestamp
            })

        # ------------------------------------------
        # DETECTION RULE 004
        # ONE IP TARGETING THREE DISTINCT ACCOUNTS
        # WITHIN TEN MINUTES
        # ------------------------------------------

        spraying_history = password_spraying_history_by_ip[
            ip_address
        ]

        while (
            spraying_history
            and timestamp - spraying_history[0][0] > window
        ):
            spraying_history.popleft()

        previous_accounts = {
            recorded_username
            for _, recorded_username in spraying_history
        }

        spraying_history.append((timestamp, username))

        current_accounts = {
            recorded_username
            for _, recorded_username in spraying_history
        }

        if (
            len(previous_accounts) < TARGETED_ACCOUNT_THRESHOLD
            and len(current_accounts) >= TARGETED_ACCOUNT_THRESHOLD
        ):
            password_spraying_alerts_by_ip.append({
                "ip": ip_address,
                "account_count": len(current_accounts),
                "accounts": sorted(current_accounts),
                "timestamp": original_timestamp
            })

    # ----------------------------------------------
    # RETURN INVESTIGATION RESULTS
    # ----------------------------------------------

    return {
        "total_events": len(valid_events),

        "successful_logins": successful_logins,
        "failed_logins": failed_logins,

        "invalid_records": len(invalid_records),
        "invalid_record_details": list(invalid_records),

        "failed_attempts_by_user": dict(
            failed_attempts_by_user
        ),

        "failed_attempts_by_ip": dict(
            failed_attempts_by_ip
        ),

        "accounts_targeted_by_ip": {
            ip_address: set(usernames)
            for ip_address, usernames
            in accounts_targeted_by_ip.items()
        },

        "successful_after_failures": successful_after_failures,

        "successful_after_failures_history":
            successful_after_failures_history,

        "failed_login_alerts_by_user":
            failed_login_alerts_by_user,

        "failed_login_alerts_by_ip":
            failed_login_alerts_by_ip,

        "password_spraying_alerts_by_ip":
            password_spraying_alerts_by_ip
    }


# ==================================================
# FUNCTION 3: GENERATE INVESTIGATION REPORT
# ==================================================

def generate_report(results):

    print("\n" + "=" * 50)
    print("CIPHERNORTH SECURITY LOG ANALYZER")
    print("=" * 50)

    print("\nINVESTIGATION SUMMARY")
    print("-" * 50)

    print(f"Valid events processed: {results['total_events']}")
    print(f"Successful logins: {results['successful_logins']}")
    print(f"Failed logins: {results['failed_logins']}")

    invalid_count = results["invalid_records"]

    if isinstance(invalid_count, int):
        displayed_invalid_count = invalid_count
    else:
        displayed_invalid_count = len(invalid_count)

    print(f"Invalid records: {displayed_invalid_count}")

    # ----------------------------------------------
    # INVALID RECORDS
    # ----------------------------------------------

    print("\nINVALID RECORDS")
    print("-" * 50)

    invalid_details = results.get(
        "invalid_record_details",
        []
    )

    if invalid_details:

        for record in invalid_details:

            if isinstance(record, tuple):
                line_number, reason = record
            else:
                line_number = record.get("line_number", "?")
                reason = record.get("reason", "Unknown error")

            print(f"Line {line_number}: {reason}")

    else:
        print("No invalid records detected.")

    # ----------------------------------------------
    # DETECTION RULE 001
    # ----------------------------------------------

    user_alerts = results.get(
        "failed_login_alerts_by_user",
        []
    )

    print("\nDETECTION RULE 001: REPEATED FAILED LOGINS BY USER")
    print("-" * 50)

    for alert in user_alerts:

        print(
            f"WARNING: {alert['username']} generated "
            f"{alert['failures']} failed attempts!"
        )

        print(
            f"Detection window: "
            f"{FAILED_LOGIN_WINDOW_MINUTES} minutes"
        )

        print(f"Last observed IP: {alert['ip']}")
        print(f"Alert timestamp: {alert['timestamp']}")

    if not user_alerts:
        print("No matching activity detected.")

    print(f"Accounts flagged: {len(user_alerts)}")

    # ----------------------------------------------
    # DETECTION RULE 002
    # ----------------------------------------------

    ip_alerts = results.get(
        "failed_login_alerts_by_ip",
        []
    )

    print("\nDETECTION RULE 002: REPEATED FAILED LOGINS BY IP")
    print("-" * 50)

    for alert in ip_alerts:

        print(
            f"WARNING: {alert['ip']} generated "
            f"{alert['failures']} failed attempts!"
        )

        print(
            f"Detection window: "
            f"{FAILED_LOGIN_WINDOW_MINUTES} minutes"
        )

        print(f"Alert timestamp: {alert['timestamp']}")

    if not ip_alerts:
        print("No suspicious IP addresses detected.")

    print(f"IP addresses flagged: {len(ip_alerts)}")

    # ----------------------------------------------
    # DETECTION RULE 003
    # ----------------------------------------------

    success_alerts = results.get(
        "successful_after_failures",
        {}
    )

    print("\nDETECTION RULE 003: SUCCESS AFTER REPEATED FAILURES")
    print("-" * 50)

    for username, details in success_alerts.items():

        print(
            f"WARNING: {username} logged in "
            "after repeated failures!"
        )

        print(f"Failed attempts: {details['failures']}")
        print(f"Successful login time: {details['timestamp']}")
        print(f"Successful login IP: {details['ip']}")

        print(
            f"Detection window: "
            f"{FAILED_LOGIN_WINDOW_MINUTES} minutes"
        )

    if not success_alerts:
        print("No matching activity detected.")

    print(f"Accounts flagged: {len(success_alerts)}")

    # ----------------------------------------------
    # DETECTION RULE 004
    # ----------------------------------------------

    spraying_alerts = results.get(
        "password_spraying_alerts_by_ip",
        []
    )

    print("\nDETECTION RULE 004: MULTIPLE ACCOUNTS TARGETED BY ONE IP")
    print("-" * 50)

    for alert in spraying_alerts:

        print(
            f"WARNING: {alert['ip']} targeted "
            f"{alert['account_count']} accounts!"
        )

        print(
            f"Detection window: "
            f"{FAILED_LOGIN_WINDOW_MINUTES} minutes"
        )

        print(f"Accounts: {', '.join(alert['accounts'])}")
        print(f"Alert timestamp: {alert['timestamp']}")

    if not spraying_alerts:
        print(
            "No IP addresses targeted enough accounts "
            "to trigger an alert."
        )

    print(f"IP addresses flagged: {len(spraying_alerts)}")

    # ----------------------------------------------
    # HISTORICAL STATISTICS
    # ----------------------------------------------

    print("\nHISTORICAL INVESTIGATION STATISTICS")
    print("-" * 50)

    failed_by_user = results.get(
        "failed_attempts_by_user",
        {}
    )

    print("\nFailed attempts by username:")

    if failed_by_user:

        for username, count in sorted(failed_by_user.items()):
            print(f"{username}: {count}")

    else:
        print("No failed attempts recorded.")

    failed_by_ip = results.get(
        "failed_attempts_by_ip",
        {}
    )

    print("\nFailed attempts by IP address:")

    if failed_by_ip:

        for ip_address, count in sorted(failed_by_ip.items()):
            print(f"{ip_address}: {count}")

    else:
        print("No failed attempts recorded.")

    targeted_accounts = results.get(
        "accounts_targeted_by_ip",
        {}
    )

    print("\nAccounts targeted by IP address:")

    if targeted_accounts:

        for ip_address, usernames in sorted(
            targeted_accounts.items()
        ):
            print(
                f"{ip_address}: "
                f"{', '.join(sorted(usernames))}"
            )

    else:
        print("No account targeting recorded.")

    print("\n" + "=" * 50)
    print("CIPHERNORTH INVESTIGATION COMPLETE")
    print("=" * 50)


# ==================================================
# FUNCTION 4: RUN THE INVESTIGATION
# ==================================================

def run_investigation(log_file_path):

    valid_events, invalid_records = process_logs(
        log_file_path
    )

    results = analyze_events(
        valid_events,
        invalid_records
    )

    generate_report(results)

    return results


# ==================================================
# PROGRAM ENTRY POINT
# ==================================================

if __name__ == "__main__":

    log_file = (
        sys.argv[1]
        if len(sys.argv) > 1
        else DEFAULT_LOG_FILE
    )

    try:
        run_investigation(log_file)

    except FileNotFoundError as error:
        print(f"ERROR: {error}")
        sys.exit(1)
