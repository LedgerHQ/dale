"""Names of well known Solana programs and decoders of their instruction data.

A program without a decoder prints its raw instruction data. A decoding error never leaves this module.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from dale.utils import base58_encode

from .message import MessageError, Reader

SYSTEM_PROGRAM = "11111111111111111111111111111111"
SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ASSOCIATED_TOKEN_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
COMPUTE_BUDGET_PROGRAM = "ComputeBudget111111111111111111111111111111"
MEMO_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
MEMO_V1_PROGRAM = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"
SERUM_ASSERT_OWNER_PROGRAM = "4MNPdKu9wFMvEeZBMt3Eipfs5ovVWTJb31pEXDJAAxX5"
SERUM_ASSERT_OWNER_PHANTOM_PROGRAM = "DeJBGdMFa1uynnnKiwrVioatTuHmNLpyFKnmB5kaFdzQ"
STAKE_PROGRAM = "Stake11111111111111111111111111111111111111"
VOTE_PROGRAM = "Vote111111111111111111111111111111111111111"

PROGRAM_NAMES = {
    SYSTEM_PROGRAM: "System",
    SPL_TOKEN_PROGRAM: "SPL Token",
    TOKEN_2022_PROGRAM: "Token-2022",
    ASSOCIATED_TOKEN_PROGRAM: "Associated Token Account",
    COMPUTE_BUDGET_PROGRAM: "Compute Budget",
    MEMO_PROGRAM: "SPL Memo",
    MEMO_V1_PROGRAM: "SPL Memo v1",
    SERUM_ASSERT_OWNER_PROGRAM: "Serum Assert Owner",
    SERUM_ASSERT_OWNER_PHANTOM_PROGRAM: "Serum Assert Owner",
    STAKE_PROGRAM: "Stake",
    VOTE_PROGRAM: "Vote",
}

LAMPORTS_PER_SOL = 1_000_000_000

Fields = List[Tuple[str, str]]


@dataclass
class DecodedInstruction:
    program_name: str
    instruction_name: Optional[str] = None
    fields: Fields = field(default_factory=list)
    account_labels: List[str] = field(default_factory=list)
    error: Optional[str] = None


@dataclass(frozen=True)
class Decoder:
    name: str
    parse: Callable[[Reader], Fields]
    account_labels: Tuple[str, ...] = ()


def lamports_text(lamports: int) -> str:
    return f"{lamports} lamports ({lamports // LAMPORTS_PER_SOL}.{lamports % LAMPORTS_PER_SOL:09d} SOL)"


def _pubkey(reader: Reader) -> str:
    return base58_encode(reader.take(32))


def _optional_pubkey(reader: Reader) -> str:
    flag = reader.u8()
    if flag == 0:
        return "(none)"
    elif flag == 1:
        return _pubkey(reader)
    raise MessageError(f"bad option flag {flag}")


def _seed(reader: Reader) -> str:
    return repr(reader.take(reader.u64()).decode("utf-8", errors="replace"))


def _nothing(reader: Reader) -> Fields:
    return []


def _system_create_account(reader: Reader) -> Fields:
    return [("Lamports", lamports_text(reader.u64())), ("Space", str(reader.u64())), ("Owner program", _pubkey(reader))]


def _system_assign(reader: Reader) -> Fields:
    return [("Owner program", _pubkey(reader))]


def _system_transfer(reader: Reader) -> Fields:
    return [("Amount", lamports_text(reader.u64()))]


def _system_create_account_with_seed(reader: Reader) -> Fields:
    return [("Base", _pubkey(reader)), ("Seed", _seed(reader)), ("Lamports", lamports_text(reader.u64())),
            ("Space", str(reader.u64())), ("Owner program", _pubkey(reader))]


def _system_new_authority(reader: Reader) -> Fields:
    return [("New authority", _pubkey(reader))]


def _system_allocate(reader: Reader) -> Fields:
    return [("Space", str(reader.u64()))]


def _system_allocate_with_seed(reader: Reader) -> Fields:
    return [("Base", _pubkey(reader)), ("Seed", _seed(reader)), ("Space", str(reader.u64())),
            ("Owner program", _pubkey(reader))]


def _system_assign_with_seed(reader: Reader) -> Fields:
    return [("Base", _pubkey(reader)), ("Seed", _seed(reader)), ("Owner program", _pubkey(reader))]


SYSTEM_DECODERS: Dict[int, Decoder] = {
    0: Decoder("CreateAccount", _system_create_account, ("Funding account", "New account")),
    1: Decoder("Assign", _system_assign, ("Assigned account",)),
    2: Decoder("Transfer", _system_transfer, ("From", "To")),
    3: Decoder("CreateAccountWithSeed", _system_create_account_with_seed,
               ("Funding account", "Created account", "Base account")),
    4: Decoder("AdvanceNonceAccount", _nothing,
               ("Nonce account", "Recent blockhashes sysvar", "Nonce authority")),
    5: Decoder("WithdrawNonceAccount", _system_transfer,
               ("Nonce account", "Recipient", "Recent blockhashes sysvar", "Rent sysvar", "Nonce authority")),
    6: Decoder("InitializeNonceAccount", _system_new_authority,
               ("Nonce account", "Recent blockhashes sysvar", "Rent sysvar")),
    7: Decoder("AuthorizeNonceAccount", _system_new_authority, ("Nonce account", "Nonce authority")),
    8: Decoder("Allocate", _system_allocate, ("Account",)),
    9: Decoder("AllocateWithSeed", _system_allocate_with_seed, ("Allocated account", "Base account")),
    10: Decoder("AssignWithSeed", _system_assign_with_seed, ("Assigned account", "Base account")),
}

AUTHORITY_TYPES = {0: "MintTokens", 1: "FreezeAccount", 2: "AccountOwner", 3: "CloseAccount"}


def _amount(reader: Reader) -> Fields:
    return [("Amount", f"{reader.u64()} (raw token units)")]


def _amount_decimals(reader: Reader) -> Fields:
    return [("Amount", f"{reader.u64()} (raw token units)"), ("Decimals", str(reader.u8()))]


def _token_initialize_mint(reader: Reader) -> Fields:
    return [("Decimals", str(reader.u8())), ("Mint authority", _pubkey(reader)),
            ("Freeze authority", _optional_pubkey(reader))]


def _token_initialize_multisig(reader: Reader) -> Fields:
    return [("Required signers", str(reader.u8()))]


def _token_owner(reader: Reader) -> Fields:
    return [("Owner", _pubkey(reader))]


def _token_set_authority(reader: Reader) -> Fields:
    authority_type = reader.u8()
    return [("Authority type", f"{authority_type} ({AUTHORITY_TYPES.get(authority_type, 'UNRECOGNIZED')})"),
            ("New authority", _optional_pubkey(reader))]


def _token_transfer_checked_with_fee(reader: Reader) -> Fields:
    return [("Amount", f"{reader.u64()} (raw token units)"), ("Decimals", str(reader.u8())),
            ("Fee", f"{reader.u64()} (raw token units)")]


TRANSFER_FEE_EXTENSION_DISCRIMINATOR = 26
TRANSFER_CHECKED_WITH_FEE_SUB_DISCRIMINATOR = 1
TRANSFER_CHECKED_WITH_FEE_DECODER = Decoder("TransferCheckedWithFee", _token_transfer_checked_with_fee,
                                            ("Source", "Mint", "Destination", "Owner"))


TOKEN_DECODERS: Dict[int, Decoder] = {
    0: Decoder("InitializeMint", _token_initialize_mint, ("Mint", "Rent sysvar")),
    1: Decoder("InitializeAccount", _nothing, ("Account", "Mint", "Owner", "Rent sysvar")),
    2: Decoder("InitializeMultisig", _token_initialize_multisig, ("Multisig", "Rent sysvar")),
    3: Decoder("Transfer", _amount, ("Source", "Destination", "Owner")),
    4: Decoder("Approve", _amount, ("Source", "Delegate", "Owner")),
    5: Decoder("Revoke", _nothing, ("Source", "Owner")),
    6: Decoder("SetAuthority", _token_set_authority, ("Account", "Current authority")),
    7: Decoder("MintTo", _amount, ("Mint", "Destination", "Mint authority")),
    8: Decoder("Burn", _amount, ("Account", "Mint", "Owner")),
    9: Decoder("CloseAccount", _nothing, ("Account", "Destination", "Owner")),
    10: Decoder("FreezeAccount", _nothing, ("Account", "Mint", "Freeze authority")),
    11: Decoder("ThawAccount", _nothing, ("Account", "Mint", "Freeze authority")),
    12: Decoder("TransferChecked", _amount_decimals, ("Source", "Mint", "Destination", "Owner")),
    13: Decoder("ApproveChecked", _amount_decimals, ("Source", "Mint", "Delegate", "Owner")),
    14: Decoder("MintToChecked", _amount_decimals, ("Mint", "Destination", "Mint authority")),
    15: Decoder("BurnChecked", _amount_decimals, ("Account", "Mint", "Owner")),
    16: Decoder("InitializeAccount2", _token_owner, ("Account", "Mint", "Rent sysvar")),
    17: Decoder("SyncNative", _nothing, ("Account",)),
    18: Decoder("InitializeAccount3", _token_owner, ("Account", "Mint")),
    20: Decoder("InitializeMint2", _token_initialize_mint, ("Mint",)),
}

ASSOCIATED_TOKEN_LABELS = ("Payer", "Associated token account", "Owner", "Mint", "System program", "Token program",
                           "Rent sysvar")

ASSOCIATED_TOKEN_DECODERS: Dict[int, Decoder] = {
    0: Decoder("Create", _nothing, ASSOCIATED_TOKEN_LABELS),
    1: Decoder("CreateIdempotent", _nothing, ASSOCIATED_TOKEN_LABELS),
    2: Decoder("RecoverNested", _nothing, ()),
}


def _compute_budget_u32(label: str) -> Callable[[Reader], Fields]:
    def parse(reader: Reader) -> Fields:
        return [(label, str(reader.u32()))]
    return parse


def _compute_budget_price(reader: Reader) -> Fields:
    return [("Micro-lamports per compute unit", str(reader.u64()))]


COMPUTE_BUDGET_DECODERS: Dict[int, Decoder] = {
    1: Decoder("RequestHeapFrame", _compute_budget_u32("Heap bytes")),
    2: Decoder("SetComputeUnitLimit", _compute_budget_u32("Compute units")),
    3: Decoder("SetComputeUnitPrice", _compute_budget_price),
    4: Decoder("SetLoadedAccountsDataSizeLimit", _compute_budget_u32("Bytes")),
}


def _decode_with_table(program_name: str, table: Dict[int, Decoder], discriminator: int, payload: bytes,
                       full_data: bytes) -> DecodedInstruction:
    decoder = table.get(discriminator)
    if decoder is None:
        return DecodedInstruction(program_name, f"Instruction {discriminator} (not decoded)",
                                  [("Data", full_data.hex())])
    decoded = DecodedInstruction(program_name, decoder.name, [], list(decoder.account_labels))
    reader = Reader(payload)
    try:
        decoded.fields = decoder.parse(reader)
        if reader.remaining:
            decoded.error = f"{reader.remaining} trailing bytes in the instruction data"
    except MessageError as error:
        decoded.error = error.reason
        decoded.fields = [("Data", full_data.hex())]
    return decoded


def _decode_transfer_fee_extension(program_name: str, data: bytes) -> DecodedInstruction:
    if data[1] == TRANSFER_CHECKED_WITH_FEE_SUB_DISCRIMINATOR:
        table = {data[1]: TRANSFER_CHECKED_WITH_FEE_DECODER}
        return _decode_with_table(program_name, table, data[1], data[2:], data)
    return DecodedInstruction(program_name, f"TransferFeeExtension {data[1]} (not decoded)",
                              [("Data", data.hex())])


def decode_instruction(program_id: str, data: bytes) -> DecodedInstruction:
    program_name = PROGRAM_NAMES.get(program_id, "Unknown program")
    if program_id == SYSTEM_PROGRAM and len(data) >= 4:
        return _decode_with_table(program_name, SYSTEM_DECODERS, int.from_bytes(data[:4], "little"), data[4:], data)
    elif program_id == TOKEN_2022_PROGRAM and len(data) >= 2 and data[0] == TRANSFER_FEE_EXTENSION_DISCRIMINATOR:
        return _decode_transfer_fee_extension(program_name, data)
    elif program_id in (SPL_TOKEN_PROGRAM, TOKEN_2022_PROGRAM) and len(data) >= 1:
        return _decode_with_table(program_name, TOKEN_DECODERS, data[0], data[1:], data)
    elif program_id == ASSOCIATED_TOKEN_PROGRAM:
        discriminator = data[0] if data else 0
        return _decode_with_table(program_name, ASSOCIATED_TOKEN_DECODERS, discriminator, data[1:], data)
    elif program_id == COMPUTE_BUDGET_PROGRAM and len(data) >= 1:
        return _decode_with_table(program_name, COMPUTE_BUDGET_DECODERS, data[0], data[1:], data)
    elif program_id in (MEMO_PROGRAM, MEMO_V1_PROGRAM):
        return DecodedInstruction(program_name, "Memo", [("Text", repr(data.decode("utf-8", errors="replace")))])
    elif program_id in (SERUM_ASSERT_OWNER_PROGRAM, SERUM_ASSERT_OWNER_PHANTOM_PROGRAM):
        return DecodedInstruction(program_name, "AssertOwner", [("Data", data.hex())])
    else:
        return DecodedInstruction(program_name, None, [("Data", data.hex())])
