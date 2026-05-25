import socket
import json
import itertools
import hashlib
import time
import math
from multiprocessing import Pool, cpu_count
from ecdsa import SigningKey, SECP256k1
import base58
from tqdm import tqdm

#WIF_TEMPLATE -> Add your private key replacing with ? unknown characters
#If you know Public address, put here -> TARGET_ADDRESS and disable CHECK_BLOCKCHAIN = False
#                                                                                      ^^^^^
#
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
WIF_TEMPLATE = "5J?????oTC8TFRotfCGxM4z29HqcbEGvDAqLC8iGx7d56eHnkM"
CHECK_BLOCKCHAIN = True
TARGET_ADDRESS = ""
WORKERS = min(8, cpu_count())
BATCH_SIZE = 5000 

class ElectrumClient:
    def __init__(self, host="electrum3.hodlister.co", port=50002):
        self.host = host
        self.port = port

    def request(self, method, params):
        s = socket.socket()
        s.connect((self.host, self.port))

        payload = {
            "id": 1,
            "method": method,
            "params": params
        }

        s.send((json.dumps(payload) + "\n").encode())

        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if b"\n" in chunk:
                break

        s.close()

        return json.loads(data.decode())
    
electrum = ElectrumClient()

def sha256(data):
    return hashlib.sha256(data).digest()

def ripemd160(data):
    h = hashlib.new("ripemd160")
    h.update(data)
    return h.digest()

def validate_wif(wif):
    try:
        decoded = base58.b58decode(wif)
        if len(decoded) != 37:
            return None
        payload = decoded[:-4]
        checksum = decoded[-4:]
        expected = sha256(sha256(payload))[:4]
        if checksum != expected:
            return None
        if payload[0] != 0x80:
            return None
        privkey = payload[1:]
        if len(privkey) != 32:
            return None
        return privkey
    except Exception:
        return None

def private_to_uncompressed_address(privkey_bytes):
    sk = SigningKey.from_string(privkey_bytes, curve=SECP256k1)
    vk = sk.verifying_key
    pubkey = b"\x04" + vk.to_string()
    h160 = ripemd160(sha256(pubkey))
    payload = b"\x00" + h160
    checksum = sha256(sha256(payload))[:4]
    address = base58.b58encode(payload + checksum).decode()
    return address

def address_has_tx(address):
    try:
        result = electrum.request("blockchain.address.get_history", [address])
        if "result" not in result:
            return False
        return len(result["result"]) > 0
    except Exception:
        return False
    
def process_candidate(wif):
    priv = validate_wif(wif)
    if priv is None:
        return None

    addr = private_to_uncompressed_address(priv)

    if TARGET_ADDRESS:
        if addr == TARGET_ADDRESS:
            return {"FOUND": True, "wif": wif, "address": addr}
        return None

    if CHECK_BLOCKCHAIN:
        if address_has_tx(addr):
            return {"FOUND": True, "wif": wif, "address": addr}

    return None

def generate_candidates(template):
    unknown_positions = [i for i, c in enumerate(template) if c == "?"]
    for combo in itertools.product(BASE58_ALPHABET, repeat=len(unknown_positions)):
        chars = list(template)
        for pos, ch in zip(unknown_positions, combo):
            chars[pos] = ch
        yield "".join(chars)

def worker_batch(batch):
    results = []
    for wif in batch:
        r = process_candidate(wif)
        if r:
            results.append(r)
    return results

def batched(iterator, size):
    batch = []
    for item in iterator:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch

def main():
    print("=" * 60)
    print("WIF Recovery Engine | BTC")
    print("=" * 60)

    unknowns = WIF_TEMPLATE.count("?")
    total = 58 ** unknowns
    total_batches = math.ceil(total / BATCH_SIZE)

    print(f"Unknown chars : {unknowns}")
    print(f"Total combos  : {total:,}")
    print(f"Batch Size    : {BATCH_SIZE:,}")
    print(f"Workers       : {WORKERS}")

    if TARGET_ADDRESS:
        print("Mode          : local address compare (FASTEST)")
    else:
        print("Mode          : blockchain tx lookup (SLOW)")

    print()

    candidates = generate_candidates(WIF_TEMPLATE)
    
    pbar = tqdm(
        total=total_batches, 
        desc="Checking", 
        unit="batch",
        colour="green",
        dynamic_ncols=True 
    )

    start_time = time.time()
    calculated_addresses = 0

    with Pool(WORKERS) as pool:
        for results in pool.imap_unordered(worker_batch, batched(candidates, BATCH_SIZE)):
            calculated_addresses += BATCH_SIZE
            
            elapsed_time = time.time() - start_time
            speed = calculated_addresses / elapsed_time if elapsed_time > 0 else 0

            pbar.set_postfix({
                "Checked": f"{calculated_addresses:,}",
                "Speed": f"{speed:,.0f} addr/s"
            })

            pbar.update(1)

            for r in results:
                pbar.write("\n" + "=" * 60)
                pbar.write("***********CANDIDATE FOUND!!***********")
                pbar.write("-" * 60)
                pbar.write(f"WIF     : {r['wif']}")
                pbar.write(f"Address : {r['address']}")
                pbar.write("-" * 60 + "\n")

                with open("found.txt", "a") as f:
                    f.write(str(r) + "\n")

    pbar.close()
    print("\nWork done.")

if __name__ == "__main__":
    main()
