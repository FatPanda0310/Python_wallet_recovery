import os
import binascii
import hashlib
import ecdsa
import base58

"""
compare_origin.py
-----------------
Continuously generate random Bitcoin private keys and corresponding addresses.
If a generated address matches any of the addresses listed in `origin_address.txt`,
store the details in `gold.txt` and stop.

The script re-uses the key-pair generation utilities already present in the
project (`btc-hack.py`) to avoid additional dependencies.
"""

ORIGIN_FILE = "origin_address.txt"
OUTPUT_FILE = "gold.txt"

# ----------------------------------------------------------------------------
# Key / address helpers (copied from btc-hack.py)
# ----------------------------------------------------------------------------

def generate_private_key():
    """Return a 32-byte cryptographically secure random private key (hex)."""
    return binascii.hexlify(os.urandom(32)).decode("utf-8")


def private_key_to_WIF(private_key: str) -> str:
    var80 = "80" + private_key
    first_sha = hashlib.sha256(binascii.unhexlify(var80)).hexdigest()
    second_sha = hashlib.sha256(binascii.unhexlify(first_sha)).hexdigest()
    checksum = second_sha[:8]
    return base58.b58encode(binascii.unhexlify(var80 + checksum)).decode("utf-8")


def private_key_to_public_key(private_key: str) -> str:
    signing_key = ecdsa.SigningKey.from_string(
        binascii.unhexlify(private_key), curve=ecdsa.SECP256k1
    )
    verifying_key = signing_key.verifying_key
    return "04" + binascii.hexlify(verifying_key.to_string()).decode("utf-8")


def public_key_to_address(public_key: str) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    # Perform SHA-256 followed by RIPEMD-160
    ripemd = hashlib.new("ripemd160")
    ripemd.update(hashlib.sha256(binascii.unhexlify(public_key)).digest())
    payload = "00" + ripemd.hexdigest()  # Main-net prefix

    # Double SHA-256 for checksum
    checksum_full = hashlib.sha256(
        hashlib.sha256(binascii.unhexlify(payload)).digest()
    ).hexdigest()
    checksum = checksum_full[:8]

    address_hex = payload + checksum
    n = int(address_hex, 16)

    # Convert hex to Base58
    output = []
    while n > 0:
        n, remainder = divmod(n, 58)
        output.append(alphabet[remainder])
    # Handle leading zeros (each 00 byte -> "1" in Base58)
    leading_zero_bytes = len(address_hex) - len(address_hex.lstrip("0"))
    output.extend("1" * (leading_zero_bytes // 2))

    return "".join(reversed(output))


# ----------------------------------------------------------------------------
# Main search loop
# ----------------------------------------------------------------------------

def load_origin_addresses(path: str) -> set[str]:
    """Return a set of non-empty lines (addresses) from *path*."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return {line.strip() for line in f if line.strip()}
    except FileNotFoundError:
        print(f"[!] {path} not found. Create the file and put one address per line.")
        return set()


def save_match(address: str, private_key: str):
    """Append the winning key-pair details to OUTPUT_FILE."""
    with open(OUTPUT_FILE, "a", encoding="utf-8") as f:
        f.write(
            "Address: {}\n".format(address)
            + "Private key (hex): {}\n".format(private_key)
            + "WIF: {}\n".format(private_key_to_WIF(private_key))
            + "Public key: {}\n\n".format(private_key_to_public_key(private_key).upper())
        )


if __name__ == "__main__":
    targets = load_origin_addresses(ORIGIN_FILE)
    if not targets:
        raise SystemExit("No origin addresses to match against. Exiting.")

    print(f"[*] Loaded {len(targets)} target address(es). Starting search …")

    iterations = 0
    while True:
        iterations += 1
        pk = generate_private_key()
        pub = private_key_to_public_key(pk)
        addr = public_key_to_address(pub)

        if addr in targets:
            print("[+] MATCH FOUND after", iterations, "tries ->", addr)
            save_match(addr, pk)
            break  # Stop searching once a match is found
        # Optional: display progress every so often
        if iterations % 10000 == 0:
            print(f"Checked {iterations:,} keys – no match yet.")
            print({addr})


