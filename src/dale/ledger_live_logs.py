"""APDU extraction from Ledger Live exported logs.

DALE does not own this logic: it is a Python copy of the Ledger Live LogsViewer
(https://live.ledger.tools/logsviewer, "Download apdus" button). The LogsViewer is maintained by the Ledger Live
team, who own the log format.

Source, copied on 2026-11-30 from ledger-live `develop` at commit 3904c5abb08f92e4a4b451cbbf9c60f1b353364d:
https://github.com/LedgerHQ/ledger-live/blob/3904c5abb08f92e4a4b451cbbf9c60f1b353364d/apps/web-tools/src/pages/logsviewer.tsx

Do not add DALE-specific parsing here. When DALE stops reading recent Ledger Live logs, copy the latest upstream code
again and update the commit above. Each function below names the upstream code it comes from.
"""

import json
import re
from typing import Any

# Upstream: `dmkLoggerTags`, logsviewer.tsx#L102
DMK_LOGGER_TAGS = ["live-dmk-logger", "DMK"]  # "live-dmk-logger" is kept for backward compatibility


# Upstream: `isDmkLog`, logsviewer.tsx#L104-L106
def is_dmk_log(log: dict[str, Any]) -> bool:
    log_type = log.get("type")
    return isinstance(log_type, str) and any(log_type.startswith(tag) for tag in DMK_LOGGER_TAGS)


# Upstream: `parseLogs`, logsviewer.tsx#L157-L190
# Parses an exported logs file. Supports a JSON array, an object wrapping an
# array, or newline-delimited JSON (skipping any non-JSON noise lines).
# Raises ValueError if the text is not a logs file.
def parse_logs(txt: str) -> list[dict[str, Any]]:
    obj: Any
    try:
        obj = json.loads(txt)
    except ValueError:
        parsed: list[Any] = []
        for line in (raw.strip() for raw in txt.split("\n")):
            if not line:
                continue
            try:
                parsed.append(json.loads(line))
            except ValueError:
                pass  # skip non-JSON lines
        if len(parsed) == 0:
            raise ValueError("not valid JSON nor newline-delimited JSON")
        obj = parsed
    arr: Any
    if isinstance(obj, list):
        arr = obj
    elif isinstance(obj, dict):
        arr = next((value for value in obj.values() if isinstance(value, list)), None)
    else:
        arr = None
    if not isinstance(arr, list):
        raise ValueError("expected a JSON array of log entries")
    return [{"index": index, **(entry if isinstance(entry, dict) else {})} for index, entry in enumerate(arr)]


# Upstream: `apdusLogs` and `apdus`, logsviewer.tsx#L620-L636
# Returns the same text as the LogsViewer "Download apdus" button: one "=> ..." or "<= ..." line per APDU.
def extract_apdus(logs: list[dict[str, Any]]) -> str:
    apdus_logs = [
        log for log in reversed(logs)
        if log.get("type") == "apdu" or (is_dmk_log(log) and str(log.get("message")).startswith("[exchange]"))
    ]
    # copy when stripping the prefix so we don't mutate the shared log objects
    apdus_logs = [
        {**log, "message": re.sub(r"^\[exchange\] ", "", log["message"], count=1)} if is_dmk_log(log) else log
        for log in apdus_logs
    ]
    apdus_logs.sort(key=lambda log: log["index"])
    deduplicated: list[dict[str, Any]] = []
    for log in apdus_logs:
        if deduplicated and deduplicated[-1].get("message") == log.get("message"):
            continue
        deduplicated.append(log)
    return "\n".join(str(log.get("message", "")) for log in deduplicated)
