import os, json, hashlib, time
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.SecretSharing import Shamir
from local_cloud import LocalCloudManager

# =========================================================
# 1.  SHA-512 MERKLE TREE
# =========================================================
class MerkleTree:
    """Merkle Tree using SHA-512 hashes"""
    def __init__(self, chunks):
        self.leaves = [self.hash_data(c) for c in chunks]
        self.root = self.build_tree(self.leaves)

    def hash_data(self, data: bytes):
        return hashlib.sha512(data).hexdigest()

    def build_tree(self, leaves):
        current = leaves
        while len(current) > 1:
            if len(current) % 2 == 1:
                current.append(current[-1])  # duplicate last if odd
            next_level = []
            for i in range(0, len(current), 2):
                combined = (current[i] + current[i+1]).encode()
                next_level.append(hashlib.sha512(combined).hexdigest())
            current = next_level
        return current[0] if current else None


# =========================================================
# 2.  PROOF-OF-WORK BLOCKCHAIN
# =========================================================
class Block:
    def __init__(self, index, timestamp, data, previous_hash, merkle_root=None):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.merkle_root = merkle_root
        self.nonce = 0
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        raw = json.dumps({
            "index": self.index,
            "timestamp": self.timestamp,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "merkle_root": self.merkle_root,
            "nonce": self.nonce
        }, sort_keys=True)
        return hashlib.sha512(raw.encode()).hexdigest()

    def mine_block(self, difficulty):
        """Simple Proof-of-Work"""
        target = "0" * difficulty
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.calculate_hash()
        print(f"Mined Block #{self.index} | Hash: {self.hash[:16]}... | Nonce: {self.nonce}")


class AuditBlockchain:
    def __init__(self, difficulty=3):
        self.chain = [self.create_genesis()]
        self.difficulty = difficulty

    def create_genesis(self):
        return Block(0, time.time(), {"event": "Genesis"}, "0")

    def latest(self):
        return self.chain[-1]

    def add_block(self, data, merkle_root=None):
        prev = self.latest()
        new_block = Block(len(self.chain), time.time(), data, prev.hash, merkle_root)
        new_block.mine_block(self.difficulty)
        self.chain.append(new_block)
        return new_block

    def verify_chain(self):
        for i in range(1, len(self.chain)):
            cur = self.chain[i]
            prev = self.chain[i-1]
            if cur.hash != cur.calculate_hash():
                return False
            if cur.previous_hash != prev.hash:
                return False
        return True


# =========================================================
# 3.  SECURE LOCKER (AES + SSS + Merkle + Blockchain)
# =========================================================
class SecureLockerV2:
    def __init__(self, threshold=2, num_shares=3):
        self.cloud = LocalCloudManager()
        self.blockchain = AuditBlockchain(difficulty=2)  # reduce difficulty for speed
        self.threshold = threshold
        self.num_shares = num_shares

    def encrypt_and_upload(self, filepath, user="anonymous"):
        print("\n=== ADVANCED SECURE UPLOAD ===")
        with open(filepath, "rb") as f:
            data = f.read()

        #AES encryption
        key = get_random_bytes(16)
        cipher = AES.new(key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        encrypted_data = cipher.nonce + ciphertext + tag
        file_hash = hashlib.sha512(data).hexdigest()
        file_id = file_hash[:16]
        print(f"File ID: {file_id}")

        #Split key using Shamir
        shares = Shamir.split(self.threshold, self.num_shares, key)
        print(f"Key split into {self.num_shares} shares (threshold={self.threshold})")

        #Upload encrypted chunks
        chunk_paths = self.cloud.upload_file_chunks(file_id, encrypted_data)

        #Build Merkle tree
        chunk_bytes = [open(v['path'], 'rb').read() for v in chunk_paths.values()]
        merkle = MerkleTree(chunk_bytes)
        merkle_root = merkle.root
        print(f"Merkle Root: {merkle_root[:32]}...")

        #Upload key shares
        share_paths = self.cloud.upload_key_shares(file_id, shares)

        #Record to blockchain
        data_block = {
            "event": "FILE_UPLOAD",
            "user": user,
            "file_id": file_id,
            "file_hash_sha512": file_hash,
            "chunks": {k: v['sha512'] for k,v in chunk_paths.items()},
            "shares": {k: v['sha512'] for k,v in share_paths.items()}
        }
        self.blockchain.add_block(data_block, merkle_root)

        # 7Save metadata
        meta = {
            "file_id": file_id,
            "merkle_root": merkle_root,
            "file_hash": file_hash,
            "chunks": chunk_paths,
            "shares": share_paths
        }
        with open("file_metadata_phase2.json", "w") as f:
            json.dump(meta, f, indent=2)
        print("Metadata saved → file_metadata_phase2.json")

        return meta


# =========================================================
# 4.  RUN EXAMPLE
# =========================================================
if __name__ == "__main__":
    locker = SecureLockerV2()
    meta = locker.encrypt_and_upload("sensitive_document.pdf", user="alice@example.com")

    print("\n=== BLOCKCHAIN AUDIT TRAIL ===")
    for b in locker.blockchain.chain:
        print(f"\nBlock #{b.index} | Hash: {b.hash[:40]}...")
        print(f"  Prev: {b.previous_hash[:40]}...")
        print(f"  Data: {b.data['event']} | File ID: {b.data.get('file_id','-')}")
        if b.merkle_root:
            print(f"  Merkle Root: {b.merkle_root[:40]}...")

    print("\nBlockchain valid:", locker.blockchain.verify_chain())
