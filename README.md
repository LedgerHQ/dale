# Dummy APDU Logger, Explained

This project aims at parsing all kinds of APDU exchange files, and displaying
them in an understandable fashion.

Accessible at https://ledgerhq.github.io/dale/

## Local install

From the top of the repo, given you have the right to install the package
(either root or in a `virtualenv`):

```
pip install .
```

## Usage

Once installed, you should now have a `dale` command:

```
$ dale -h
usage: dale [-h] [--reverse] APDU_FILE

Explicit logging of a list of APDUs

positional arguments:
  APDU_FILE   The file containing the list of APDUs

options:
  -h, --help  show this help message and exit
  --reverse   Read APDU file in reverse order (bottom to top)
```

## File format

DALE reads APDU files with the following content:
```
# Comment
=> <APDU>
<= <RAPDU>
# Example
=> e003000500102020
<= 9000
```

DALE can also extract the APDU content from Ledger Live logs.
The extraction is a copy of the [Ledger Live LogsViewer](https://live.ledger.tools/logsviewer)
(see `src/dale/ledger_live_logs.py`). Logs from mid-2025, which the LogsViewer no longer reads, are handled by
`src/dale/legacy_ledger_live_logs.py`.

### Reversed logs

Warning: sometimes Ledger Live does not record the APDU logs in the correct order.
For example, Ledger Live mobile logs are stored newest first.
If you encounter errors using DALE while decoding logs you may try to use the `--reverse` command line option.

## Web version

https://ledgerhq.github.io/dale/ runs DALE in the browser with [Pyodide](https://pyodide.org), without a server.
The `Deploy DALE web to GitHub Pages` workflow deploys it on each push to `master`.

To test it locally, run the following commands, then open http://localhost:8000:
```
./build_site.sh
python3 -m http.server -d site
```

## Tests

```
pip install '.[tests]'
pytest
```

`tests/test_decode.py` compares the DALE output with saved files. After a deliberate change to the output, regenerate
them with `DALE_UPDATE_EXPECTED=1 pytest tests/test_decode.py` and review the diff. Its inputs are recorded from the
app-exchange tests on Speculos with `tests/data/decode/record.sh`.

Do not add real Ledger Live logs to this repository: they contain user data, such as xpubs, account IDs and the
analytics user ID. The logs in `tests/data/ledger_live_logs/` are made up.
