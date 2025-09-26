import os
import re

"""
categorize_sure_addresses.py
----------------------------
Parse `sure.txt`, which contains Bitcoin addresses followed by their balances, and distribute
addresses into separate files based on their format:

1. legacy_p2pkh.txt   – addresses starting with `1`
2. p2sh.txt           – addresses starting with `3`
3. bech32_p2wpkh.txt  – SegWit v0 (bech32) starting with `bc1q`
4. taproot_p2tr.txt   – Taproot v1 (bech32m) starting with `bc1p`
5. unknown.txt        – any address that does not match the above (for review)

Each output file is OVERWRITTEN on every run.
The script keeps memory usage low by processing the input file line-by-line.
"""

SOURCE_FILE = "sure.txt"
CATEGORY_FILES = {
    "legacy_p2pkh": "legacy_p2pkh.txt",
    "p2sh": "p2sh.txt",
    "bech32_p2wpkh": "bech32_p2wpkh.txt",
    "taproot_p2tr": "taproot_p2tr.txt",
    "unknown": "unknown.txt",
}

# Pre-compiled regexes for small performance gain on huge files
_BECH32_RE = re.compile(r"\b(bc1[qp][a-z0-9]{10,})\b", re.IGNORECASE)
_BASE58_RE = re.compile(r"\b([13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")


def extract_address(line: str) -> str | None:
    """Return the first Bitcoin-looking substring in *line* or None."""
    # First check bech32 (must come first because they can contain '1' too)
    m = _BECH32_RE.search(line)
    if m:
        return m.group(1)
    # Then Base58 legacy/P2SH
    m = _BASE58_RE.search(line)
    if m:
        return m.group(1)
    return None


def categorize(addr: str) -> str:
    """Return a bucket key for *addr* (all lowercase)."""
    addr_low = addr.lower()
    if addr_low.startswith("1"):
        return "legacy_p2pkh"
    if addr_low.startswith("3"):
        return "p2sh"
    if addr_low.startswith("bc1q"):
        return "bech32_p2wpkh"
    if addr_low.startswith("bc1p"):
        return "taproot_p2tr"
    return "unknown"


def main() -> None:
    if not os.path.isfile(SOURCE_FILE):
        raise SystemExit(f"[!] {SOURCE_FILE} not found in current directory.")

    # Prepare file handles in advance (overwrite mode)
    files: dict[str, "IO[str]"] = {}
    try:
        for key, path in CATEGORY_FILES.items():
            files[key] = open(path, "w", encoding="utf-8")

        with open(SOURCE_FILE, "r", encoding="utf-8", errors="ignore") as src:
            for line in src:
                addr = extract_address(line)
                if not addr:
                    continue  # nothing bitcoin-looking
                bucket = categorize(addr)
                # Write raw address (without balance) one-per-line
                files[bucket].write(addr + "\n")

    finally:
        for f in files.values():
            f.close()

    # Print simple summary
    for key, path in CATEGORY_FILES.items():
        try:
            count = sum(1 for _ in open(path, "r", encoding="utf-8"))
        except FileNotFoundError:
            count = 0
        print(f"[*] {path}: {count} address(es)")


if __name__ == "__main__":
    main()
