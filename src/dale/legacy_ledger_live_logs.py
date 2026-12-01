"""APDU extraction from Ledger Live logs of mid-2025, which the Ledger Live LogsViewer no longer reads.

From about June to November 2025, Ledger Live logged APDUs as "live-dmk-logger" entries with a structured payload:
- sent APDU: message "Sending APDU" (until about July 2025) or "[sendApdu]" (after), APDU in data.data.apdu.hex
- response: message "Received APDU Response", data in data.data.response.data.hex and status word in
  data.data.response.statusCode.hex

Recent logs are read by ledger_live_logs.py, a copy of the LogsViewer. DALE calls this module only when that copy finds
no APDU, so this code cannot change the output for recent logs. This format is not produced anymore: do not update this
code for new formats, copy the LogsViewer again instead.
"""

from typing import Any

LEGACY_DMK_LOGGER_TYPE = "live-dmk-logger"
SENT_APDU_MESSAGES = ("Sending APDU", "[sendApdu]")
RECEIVED_APDU_MESSAGE = "Received APDU Response"


def _hex(value: str) -> str:
    return value[len("0x"):] if value.startswith("0x") else value


# Returns one "=> ..." or "<= ..." line per APDU, in log order.
def extract_legacy_apdus(logs: list[dict[str, Any]]) -> list[str]:
    apdus: list[str] = []
    for log in logs:
        if log.get("type") != LEGACY_DMK_LOGGER_TYPE:
            continue
        message = log.get("message")
        try:
            payload = log["data"]["data"]
            if message in SENT_APDU_MESSAGES:
                apdus.append("=> " + _hex(payload["apdu"]["hex"]))
            elif message == RECEIVED_APDU_MESSAGE:
                response = payload["response"]
                apdus.append("<= " + _hex(response["data"]["hex"]) + _hex(response["statusCode"]["hex"]))
        except (KeyError, TypeError, AttributeError):
            continue  # not an APDU entry
    return apdus
