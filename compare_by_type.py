import os
import binascii
import hashlib
import ecdsa
import base58
from typing import Tuple

"""
compare_by_type.py
------------------
Generate random private keys and derive four Bitcoin address formats:
1. legacy P2PKH   (Base58, starts with "1")
2. nested-P2WPKH  (P2SH, starts with "3")
3. bech32 P2WPKH  (SegWit v0,  "bc1q…")
4. taproot P2TR   (SegWit v1,  "bc1p…")

For each format the script loads the corresponding list of target addresses:
legacy  -> legacy_p2pkh.txt
p2sh    -> p2sh.txt
bech32  -> bech32_p2wpkh.txt
taproot -> taproot_p2tr.txt

If a generated address is found in *its* target set, the script appends the
private key + address (all four variants) to gold.txt and exits.

Note: The probability of a hit is effectively zero; this is educational code.
"""

# ---------------------------------------------------------------------------
# Helper: Bech32 / Bech32m encoding (BIP-173/350) – minimal implementation
# ---------------------------------------------------------------------------

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CHARSET_REV = {c: i for i, c in enumerate(CHARSET)}


def _polymod(values):
    """Internal bech32 checksum."""
    GEN = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= GEN[i] if ((top >> i) & 1) else 0
    return chk


def _hrp_expand(hrp: str):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _create_checksum(hrp: str, data, spec: str):
    values = _hrp_expand(hrp) + data
    const = 0x2bc830a3 if spec == "BECH32M" else 1
    polymod = _polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _bech32_encode(hrp: str, data, spec="BECH32"):
    combined = data + _create_checksum(hrp, data, spec)
    return hrp + "1" + "".join([CHARSET[d] for d in combined])


def convertbits(data: bytes, from_bits: int, to_bits: int, pad: bool = True):
    """General power-of-two base conversion."""
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << to_bits) - 1
    for value in data:
        if value < 0 or value >> from_bits:
            return None
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        return None
    return ret


# ---------------------------------------------------------------------------
# Key & address generation helpers
# ---------------------------------------------------------------------------

HRP = "bc"  # main-net


def generate_private_key() -> str:
    return binascii.hexlify(os.urandom(32)).decode()


def private_key_to_public_key(priv_hex: str) -> bytes:
    sk = ecdsa.SigningKey.from_string(binascii.unhexlify(priv_hex), curve=ecdsa.SECP256k1)
    vk = sk.verifying_key
    return b"\x04" + vk.to_string()


def hash160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


# legacy P2PKH (Base58, version 0x00)

def address_p2pkh(pubkey: bytes) -> str:
    vh160 = b"\x00" + hash160(pubkey)
    checksum = hashlib.sha256(hashlib.sha256(vh160).digest()).digest()[:4]
    return base58.b58encode(vh160 + checksum).decode()


# nested P2WPKH (P2SH) – Base58 version 0x05

def address_p2sh_p2wpkh(pubkey: bytes) -> str:
    redeem = b"\x00\x14" + hash160(pubkey)  # 0 <20-byte-hash>
    h160 = hash160(redeem)
    vh160 = b"\x05" + h160
    checksum = hashlib.sha256(hashlib.sha256(vh160).digest()).digest()[:4]
    return base58.b58encode(vh160 + checksum).decode()


# bech32 P2WPKH (SegWit v0)

def address_bech32_p2wpkh(pubkey: bytes) -> str:
    prog = hash160(pubkey)
    data = [0] + convertbits(prog, 8, 5)
    return _bech32_encode(HRP, data, spec="BECH32")


# taproot P2TR (SegWit v1, bech32m)

def address_taproot(pubkey: bytes) -> str:
    # x-only pubkey = first 32 bytes (drop 0x04 prefix & y coord)
    xonly = pubkey[1:33]
    data = [1] + convertbits(xonly, 8, 5)
    return _bech32_encode(HRP, data, spec="BECH32M")


# ---------------------------------------------------------------------------
# Mapping of types to generation & target files
# ---------------------------------------------------------------------------

TYPES = {
    "legacy_p2pkh": (address_p2pkh, "legacy_p2pkh.txt"),
    "p2sh": (address_p2sh_p2wpkh, "p2sh.txt"),
    "bech32": (address_bech32_p2wpkh, "bech32_p2wpkh.txt"),
    "taproot": (address_taproot, "taproot_p2tr.txt"),
}

OUTPUT_FILE = "gold.txt"


# ---------------------------------------------------------------------------
# Main loop per type
# ---------------------------------------------------------------------------

def load_targets(path: str):
    if not os.path.isfile(path):
        return set()
    with open(path, "r", encoding="utf-8") as f:
        return {line.strip().lower() for line in f if line.strip()}


def save_hit(addr: str, priv: str, typ: str):
    with open(OUTPUT_FILE, "a", encoding="utf-8") as f:
        f.write(f"TYPE: {typ}\nADDRESS: {addr}\nPRIVATE: {priv}\n\n")


def main():
    # Pre-load all target sets once
    targets = {}
    for typ, (_, path) in TYPES.items():
        s = load_targets(path)
        if s:
            targets[typ] = s
            print(f"[*] {typ}: loaded {len(s):,} targets from {path}")
        else:
            print(f"[!] {typ}: no targets found (file {path}) – will skip this type")

    iterations = 0
    while True:
        iterations += 1
        priv = generate_private_key()
        pub = private_key_to_public_key(priv)

        for typ, (gen_fn, _) in TYPES.items():
            if typ not in targets:
                continue  # no targets for this type
            addr = gen_fn(pub)
            if addr.lower() in targets[typ]:
                print(f"[+] MATCH! {typ} address {addr} after {iterations:,} keys")
                save_hit(addr, priv, typ)
                return  # exit program

        if iterations % 100000 == 0:
            print(f"Tried {iterations:,} keys across {len(targets)} active types – no match yet")
            print({addr})

if __name__ == "__main__":
    main()
