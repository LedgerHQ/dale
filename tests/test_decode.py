"""Full decoding of recorded APDU exchanges, compared with the saved DALE output.

Each folder in data/decode/ holds the input (apdus.txt) and the expected DALE output (expected.txt).
The inputs are recorded from ragger tests on Speculos: the app-exchange tests with data/decode/record.sh, the
app-solana tests (solana_* folders) with data/decode/record_solana.sh, and the app-ethereum tests (ethereum_* folders)
with data/decode/record_ethereum.sh. Each script names the test behind each folder.
They use the Speculos seed and the Ledger TEST keys: do not add inputs that contain user data.

After a deliberate change to the DALE output, regenerate the expected files and review the diff:
    DALE_UPDATE_EXPECTED=1 pytest tests/test_decode.py
"""

import os
from pathlib import Path

import pytest

from dale.logger import process_text

# Hidden folders, such as editor or tool settings, are not cases
CASES = sorted(path for path in (Path(__file__).parent / "data" / "decode").iterdir()
               if path.is_dir() and not path.name.startswith("."))


@pytest.mark.parametrize("case", CASES, ids=lambda path: path.name)
def test_decode(case):
    # With a final newline, as most editors save text files
    output = process_text((case / "apdus.txt").read_text(encoding="utf8")) + "\n"
    expected = case / "expected.txt"
    if os.environ.get("DALE_UPDATE_EXPECTED") == "1":
        expected.write_text(output, encoding="utf8")
    assert output == expected.read_text(encoding="utf8")
