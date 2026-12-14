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
usage: dale [-h] [--reverse {auto,on,off}] [--app {exchange,solana,ethereum,all}] APDU_FILE

Explicit logging of a list of APDUs

positional arguments:
  APDU_FILE             The file containing the list of APDUs

options:
  -h, --help            show this help message and exit
  --reverse {auto,on,off}
                        Order of the APDUs of the file.
                        on: read it in reverse order (bottom to top).
                        off: read it in file order (top to bottom).
                        auto: detect logs recorded newest first, and read them bottom to top.
                        Default: auto. With on or off the detection does not run
  --app {exchange,solana,ethereum,all}
                        Application to decode. Repeat it to select several, with at most one of solana, ethereum.
                        Default: all, every application
```

## Application selection

Exchange, Solana and Ethereum all use `CLA E0`, and their instructions overlap. Select the applications that decode
the APDUs:

- Command line: `--app`, once for each application, for example `dale --app exchange --app solana apdus.txt`.
- Web version: the checkboxes below the file button.

You can select Exchange, and at most one of Solana and Ethereum (for a swap, select Exchange and the application of the
swapped coin).

The default is all the applications: `all` on the command line, the All checkbox in the web version. Then an APDU that
several applications can take goes to the first one in this order: Exchange, Solana, Ethereum. In the web version,
tick an application to untick All, and untick all the applications to get All again.

The APDUs of the applications that are not selected print raw. The OS APDUs (`CLA B0` and the application opening) are
always decoded.

When several applications are selected, dale follows the application that runs, and tries its decoder first:
- After a successful application opening (`E0 D8`): the opened application.
- After a successful START_SIGNING_TRANSACTION: the application of the FROM coin configuration, which signs. This
  configuration is in CHECK_REFUND_ADDRESS for a swap, and in CHECK_ASSET_IN for sell and fund.
- After a successful application exit (`B0 A7`): no application. The decoders keep their usual order.

The decoders of the other applications are still tried after it.

## Supported applications

- Exchange: swap, sell and fund flows, with the decoding of the partner payloads.
- PKI certificates (`CLA B0`, INS `06`): the key usage in P1 is named. The certificate body stays raw.
- Solana (`CLA E0`):
  - The commands are decoded, except the deprecated INS `01`, `02` and `03`, which stay raw.
  - Transaction messages (legacy, v0 and v1) and off-chain messages are decoded.
  - The instructions of the System, SPL Token, Associated Token Account, Compute Budget and Memo programs print in
    clear text. For Token-2022, only TransferCheckedWithFee is decoded. The other instructions, including Stake and
    Vote, print their raw data.
  - The descriptors print as TLV with tag names. The tags of the generic clear signing substructures print as numbers,
    and the IDL type pool, the account schema and the owner association value print as hex.
  - dale cannot know which application receives an APDU with `CLA E0`. It decodes an APDU as a Solana one when the APDU
    has the shape of one (see `SolanaFactory` in `src/dale/solana/solana.py`). INS `04`, `0B`, `0C` and `20` without
    data are always decoded, so the same APDUs of other applications, such as the GET_CHALLENGE of Ethereum, print as
    Solana ones. A descriptor (INS `21` to `2A`) is decoded when its first chunk holds the TLV that identifies it, for
    example the structure type. An application that sends the same structure type is also decoded as Solana.
    To prevent this, do not select Solana (see [Application selection](#application-selection)).
    A response with a status word other than `9000` ends a payload in progress.
- Ethereum (`CLA E0`):
  - The commands are decoded, except the network icon (INS `30`, P2 `01`), which stays raw.
  - Transactions (legacy, EIP-2930, EIP-1559 and EIP-7702) are decoded from their RLP. The calldata prints as hex,
    with its selector. An RLP encoding that is not canonical, and a legacy transaction without EIP-155 replay
    protection, which the application refuses, print as a warning.
  - Personal messages, EIP-712 V0, V1 (struct definitions, values and filters) and V2 (schema and values) are decoded.
  - The descriptors print as TLV with tag names, including the parameters of the generic clear signing fields. A tag
    that the parser of the descriptor does not have prints as `tag 0x..`, and a value of a length that the application
    refuses prints as hex with the reason.
  - The data that the application ignores, such as extra bytes after a derivation path, prints as `Ignored data`.
  - Addresses print in lowercase: the EIP-55 checksum is not applied.
  - The swap errors (status word `6001`) print their error codes.
  - An APDU is decoded as an Ethereum one when it has the shape of one (see `EthereumFactory` in
    `src/dale/ethereum/ethereum.py`):
    - INS `06` and `20` without data are always decoded.
    - INS `02`, `04`, `08`, `0C`, `18` and `34` need a derivation path that the application can use: `44'/60'` (or
      `44'/1'` for the testnets) or `45'`. INS `0E` needs the Ethereum 2 path `12381/3600`.
    - A descriptor is decoded when its first chunk holds its structure type or its version. A next chunk is decoded
      when it continues a payload of the same handler (for INS `04`, `1C`, `26`, `28` and `36`, the same P2).
    - The EIP-712 V1 commands are decoded after a struct definition, and until the signature.
  - Like the application, a response with an error status word (other than `9000` and `911C`) ends the payload in
    progress and the EIP-712 V1 message. The payload received so far prints with the response, decoded as far as it
    goes.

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

Sometimes Ledger Live does not record the APDU logs in the correct order.
For example, Ledger Live mobile logs are stored newest first.

By default DALE detects these logs and reads them bottom to top (it prints a line on the standard error output when it
does). The detection is conservative: when the order is not clear, the log is read as it is.
- APDU files: the first APDU line is a response (`<=`) and the last one is a command (`=>`). Comments and empty lines
  are ignored.
- Ledger Live logs: the time of the entries goes back in time, for nearly all the entries.

The detection can be wrong. Force the order with `--reverse on` (bottom to top) or `--reverse off` (top to bottom): the
detection does not run then. `--reverse auto` is the default. The web version has the same choice, "Parsing order", with three boxes: "Auto detect" (ticked by default), "Top to bottom" and "Bottom to top".

## Web version

https://ledgerhq.github.io/dale/ runs DALE in the browser with [Pyodide](https://pyodide.org), without a server.
Uploading a file decodes it at once. For pasted text, or after a change to the options, click Decode.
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
them with `DALE_UPDATE_EXPECTED=1 pytest tests/test_decode.py` and review the diff. Its inputs are recorded on Speculos
from the app-exchange tests with `tests/data/decode/record.sh`, from the app-solana tests (`solana_*` folders) with
`tests/data/decode/record_solana.sh`, and from the app-ethereum tests (`ethereum_*` folders) with
`tests/data/decode/record_ethereum.sh`.

Do not add real Ledger Live logs to this repository: they contain user data, such as xpubs, account IDs and the
analytics user ID. The logs in `tests/data/ledger_live_logs/` are made up.
