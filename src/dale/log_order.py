"""Detection of the APDU logs that are recorded newest first, so that DALE can read them bottom to top.

The detection is conservative: when the order is not clear, the log is read as it is. The user can always force the
order with --reverse on or --reverse off, see logger.py.
"""

from datetime import datetime, timezone
from typing import Any, Iterable, List, Optional

# The fields that hold the time of a Ledger Live log entry: desktop logs of 2025 and later, then desktop 2024 and mobile
TIMESTAMP_KEYS = ("timestamp", "date")
# A Ledger Live log is newest first if at least this share of the pairs of consecutive entries goes back in time...
NEWEST_FIRST_SHARE = 0.9
# ...and there are at least this number of such pairs. The entries with the same time are not counted.
MIN_PAIRS = 3

COMMAND_PREFIX = "=>"
RESPONSE_PREFIX = "<="
COMMENT_PREFIX = "#"


# True if the text of an APDU file is newest first: its first APDU line is a response and its last one is a command.
# The empty lines and the comments are not APDU lines. The prefixes are the ones of DefaultAPDUParser.
def is_newest_first_apdu_text(lines: Iterable[str]) -> bool:
    apdu_lines = [line for line in lines if line.strip() and not line.startswith(COMMENT_PREFIX)]
    if not apdu_lines:
        return False
    return apdu_lines[0].startswith(RESPONSE_PREFIX) and apdu_lines[-1].startswith(COMMAND_PREFIX)


# The time of a log entry in seconds, or None if it has none that can be read
def _entry_time(entry: Any) -> Optional[float]:
    if not isinstance(entry, dict):
        return None
    for key in TIMESTAMP_KEYS:
        value = entry.get(key)
        if isinstance(value, str):
            try:
                # Before Python 3.11, fromisoformat does not read the "Z" suffix
                time = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
            except ValueError:
                continue
            if time.tzinfo is None:
                time = time.replace(tzinfo=timezone.utc)
            return time.timestamp()
    return None


# True if the entries of a Ledger Live log are newest first: nearly all the pairs of consecutive entries go back in
# time.
# One entry out of order does not change the result. A log without clear times is not newest first.
def is_newest_first_ledger_live_logs(logs: Iterable[Any]) -> bool:
    times: List[float] = [t for t in (_entry_time(entry) for entry in logs) if t is not None]
    pairs = [(before, after) for before, after in zip(times, times[1:]) if before != after]
    if len(pairs) < MIN_PAIRS:
        return False
    backwards = sum(1 for before, after in pairs if after < before)
    return backwards >= NEWEST_FIRST_SHARE * len(pairs)
