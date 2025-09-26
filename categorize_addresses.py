import os
import re

"""
categorize_addresses.py
-----------------------
Read `origin_address.txt` and distribute Bitcoin addresses into separate files
based on their format:

1. legacy_p2pkh.txt   – addresses starting with `1`
2. p2sh.txt           – addresses starting with `3`
3. bech32_p2wpkh.txt  – SegWit v0 (bech32) starting with `bc1q`
4. taproot_p2tr.txt   – Taproot v1 (bech32m) starting with `bc1p`
5. unknown.txt        – anything that does not match the above (for review)

Each output file is overwritten on every run.
"""

SOURCE_FILE = "origin_address.txt"

CATEGORY_FILES = {
    "legacy_p2pkh": "legacy_p2pkh.txt",
    "p2sh": "p2sh.txt",
    "bech32_p2wpkh": "bech32_p2wpkh.txt",
    "taproot_p2tr": "taproot_p2tr.txt",
    "unknown": "unknown.txt",
}


def categorize(addr: str) -> str:
    addr = addr.lower()
    if addr.startswith("1"):
        return "legacy_p2pkh"
    if addr.startswith("3"):
        return "p2sh"
    if addr.startswith("bc1q"):
        return "bech32_p2wpkh"
    if addr.startswith("bc1p"):
        return "taproot_p2tr"
    return "unknown"


def main():
    if not os.path.isfile(SOURCE_FILE):
        raise SystemExit(f"[!] {SOURCE_FILE} not found in current directory.")

    # Prepare accumulators
    buckets = {key: [] for key in CATEGORY_FILES}

    with open(SOURCE_FILE, "r", encoding="utf-8") as f:
        for line in f:
            address = line.strip()
            if not address:
                continue
            cat = categorize(address)
            buckets[cat].append(address)

    # Write category files (overwrite)
    for cat, addresses in buckets.items():
        outfile = CATEGORY_FILES[cat]
        with open(outfile, "w", encoding="utf-8") as f:
            f.write("\n".join(addresses))
        print(f"[*] {outfile}: {len(addresses)} address(es)")

    print("Done.")


if __name__ == "__main__":
    main()


