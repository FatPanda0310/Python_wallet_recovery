# BTC hack v2.1
# Made by David Gilbert
# https://github.com/davidmgilbert/btc-hack
# https://www.davidmgilbert.com
#!/usr/bin/python3

import hashlib
import random
import binascii
import requests 
import ecdsa
import base58
import datetime
import time
from Crypto.Hash import keccak

start_time = datetime.datetime.now()

def bip(num):
    with open('BIP0039.txt', 'r') as f:
        words = [w for w in f.read().split() if w.strip()]
        sent = [random.choice(words) for _ in range(int(num))]
        print(f"sent: {sent}")
        return ' '.join(sent)

def hmac512(mnemonic, passphrase):
    d = mnemonic+' '+ passphrase
    return d
    
def master(hmacsha512):
    return hashlib.sha256(hmacsha512.encode("utf-8")).hexdigest().upper()


def pubkey(masterkey):
    privatekey = binascii.unhexlify(masterkey)
    s = ecdsa.SigningKey.from_string(privatekey, curve = ecdsa.SECP256k1)
    return '04' + binascii.hexlify(s.verifying_key.to_string()).decode('utf-8')

def addr(public_key):
    output = []; alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    var = hashlib.new('ripemd160')
    var.update(hashlib.sha256(binascii.unhexlify(public_key.encode())).digest())
    var = '00' + var.hexdigest() + hashlib.sha256(hashlib.sha256(binascii.unhexlify(('00' + var.hexdigest()).encode())).digest()).hexdigest()[0:8]
    count = [char != '0' for char in var].index(True) // 2
    n = int(var, 16)
    while n > 0:
        n, remainder = divmod(n, 58)
        output.append(alphabet[remainder])
    for i in range(count): output.append(alphabet[0])
    return ''.join(output[::-1])

def wif(masterkey):
    var80 = "80"+masterkey
    var = hashlib.sha256(binascii.unhexlify(hashlib.sha256(binascii.unhexlify(var80)).hexdigest())).hexdigest()
    return str(base58.b58encode(binascii.unhexlify(str(var80) + str(var[0:8]))), 'utf-8')

def eth_address_from_public_key(uncompressed_public_key_hex):
    # uncompressed_public_key_hex like '04' + 64-byte x||y hex
    if uncompressed_public_key_hex.startswith('04'):
        pub_hex = uncompressed_public_key_hex[2:]
    else:
        pub_hex = uncompressed_public_key_hex
    pub_bytes = binascii.unhexlify(pub_hex)
    k = keccak.new(digest_bits=256)
    k.update(pub_bytes)
    addr = '0x' + k.hexdigest()[-40:]
    return addr

def _post_json(url, payload):
    headers = {"Content-Type": "application/json"}
    return requests.post(url, headers=headers, json=payload, timeout=20)

def get_eth_balance(address_hex):
    # address_hex like 0x...
    try:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getBalance",
            "params": [address_hex, "latest"]
        }
        urls = [
            "https://cloudflare-eth.com",
            "https://ethereum.publicnode.com"
        ]
        for url in urls:
            try:
                r = _post_json(url, payload)
                if r.status_code != 200:
                    continue
                data = r.json()
                if isinstance(data, dict) and data.get("result"):
                    hex_wei = data.get("result")
                    return int(hex_wei, 16) / 1e18
            except Exception:
                continue
        return 0.0
    except Exception as e:
        print(f"Error getting ETH balance: {e}")
        return 0.0

def get_bnb_balance(address_hex):
    # address_hex like 0x...
    try:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getBalance",
            "params": [address_hex, "latest"]
        }
        r = _post_json("https://bsc-dataseed.binance.org/", payload)
        if r.status_code != 200:
            print(f"BSC RPC status code: {r.status_code}")
            return None
        data = r.json()
        hex_wei = data.get("result")
        if not isinstance(hex_wei, str):
            return None
        return int(hex_wei, 16) / 1e18
    except Exception as e:
        print(f"Error getting BNB balance: {e}")
        return None

def _load_addresses_from_cfg():
    cfg_path = "settings_file.cfg"
    eth_addr = None
    bsc_addr = None
    try:
        with open(cfg_path, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    k, v = line.split("=", 1)
                    k = k.strip().upper()
                    v = v.strip()
                    if k == "ETH_ADDRESS":
                        eth_addr = v
                    elif k == "BSC_ADDRESS" or k == "BNB_ADDRESS":
                        bsc_addr = v
    except Exception:
        pass
    return eth_addr, bsc_addr

def get_balance_blockstream(address):
    url = f"https://blockstream.info/api/address/{address}"
    try:
        response = requests.get(url, timeout=15)
        if response.status_code != 200:
            print(f"Blockstream status code: {response.status_code}")
            return None
        data = response.json()
        chain_stats = data.get('chain_stats', {})
        mempool_stats = data.get('mempool_stats', {})
        confirmed = chain_stats.get('funded_txo_sum', 0) - chain_stats.get('spent_txo_sum', 0)
        pending = mempool_stats.get('funded_txo_sum', 0) - mempool_stats.get('spent_txo_sum', 0)
        sats = confirmed + pending
        return sats / 1e8
    except Exception as e:
        print(f"Error calling Blockstream API: {e}")
        return None


DEFAULT_NUM_WORDS = 12

def main():
    print("Starting BTC Hack v2.1 - 12-word mode")
    print("Press Ctrl+C to stop at any time")
    print()
    
    # Fixed configuration: 12-word mnemonics, always check balance via BlockCypher
    num_words = DEFAULT_NUM_WORDS
    
    attempts = 0
    successes = 0
    
    print(f"\nStarting with {num_words} words per mnemonic")
    print("Using default BIP0039 wordlist")
    print("Balance checking: ENABLED (via Blockstream API)")
    
    # Optional: check ETH and BNB balances from settings_file.cfg once at startup
    eth_addr, bsc_addr = _load_addresses_from_cfg()
    if eth_addr:
        eth_bal = get_eth_balance(eth_addr)
        if eth_bal is not None:
            print(f"ETH balance for {eth_addr}: {eth_bal} ETH")
    if bsc_addr:
        bnb_bal = get_bnb_balance(bsc_addr)
        if bnb_bal is not None:
            print(f"BNB balance for {bsc_addr}: {bnb_bal} BNB")
    print()
    
    try:
        while True:
            attempts += 1
            
            # Generate mnemonic
            mnemonic = bip(num_words)
            print(f"Attempt #{attempts} - Mnemonic: {mnemonic}")
            
            # Generate keys and address
            hmacsha512 = hmac512(mnemonic, "")
            masterkey = master(hmacsha512)
            public_key = pubkey(masterkey)
            address = addr(public_key)
            WIF = wif(masterkey)
            eth_addr_runtime = eth_address_from_public_key(public_key)
            bsc_addr_runtime = eth_addr_runtime  # same derivation as ETH
            
            print(f"  Address: {address}")
            print(f"  Private Key: {masterkey}")
            print(f"  WIF: {WIF}")
            print(f"  ETH: {eth_addr_runtime}")
            print(f"  BNB: {bsc_addr_runtime}")
            
            # Check BTC balance via Blockstream API
            balance = get_balance_blockstream(address)
            eth_balance = get_eth_balance(eth_addr_runtime)
            bnb_balance = get_bnb_balance(bsc_addr_runtime)
            
            if balance is None:
                print(f"  Error checking balance - skipping\n")
                continue
            
            # Normalize None to 0.0 for display
            eth_balance = 0.0 if eth_balance is None else eth_balance
            bnb_balance = 0.0 if bnb_balance is None else bnb_balance
            
            print(f"  Balance: {balance} BTC")
            print(f"  ETH Balance: {eth_balance} ETH")
            print(f"  BNB Balance: {bnb_balance} BNB")
            print()

            if balance > 0.0 or (eth_balance is not None and eth_balance > 0.0) or (bnb_balance is not None and bnb_balance > 0.0):
                successes += 1
                print(f"  *** FOUND BALANCE! ***")
                print(f"  BTC: {balance} BTC, ETH: {eth_balance}, BNB: {bnb_balance}")
                print(f"  Mnemonic: {mnemonic}")
                print()
                
                # Save to file
                with open("found.txt", "a") as file:
                    file.write(f"mnemonic: {mnemonic}\n")
                    file.write(f"private key: {masterkey}\n")
                    file.write(f"address: {address}\n")
                    file.write(f"wif: {WIF}\n")
                    file.write(f"ETH: {eth_addr_runtime}\n")
                    file.write(f"BNB: {bsc_addr_runtime}\n")
                    file.write(f"BTC Balance: {balance}\n")
                    file.write(f"ETH Balance: {eth_balance}\n")
                    file.write(f"BNB Balance: {bnb_balance}\n\n")
                
                print(f"  *** Saved to found.txt ***")
                print()
            
            # Show progress every 100 attempts
            if attempts % 100 == 0:
                print(f"Progress: {attempts} attempts, {successes} successes")
                print()
            
            # Small delay to prevent overwhelming the API
            time.sleep(0.2)
            
    except KeyboardInterrupt:
        print(f"\n\nStopped by user")
        print(f"Total attempts: {attempts}")
        print(f"Total successes: {successes}")
        print(f"Success rate: {(successes/attempts*100):.6f}%" if attempts > 0 else "Success rate: 0%")
        
        pass

if __name__ == "__main__":
    main()

