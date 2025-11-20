import json
import hashlib
from web3 import Web3

# connect
w3 = Web3(Web3.HTTPProvider("http://127.0.0.1:7545"))
acct = w3.eth.accounts[0]   # unlocked by Ganache

# load contract
with open("contract_abi.json") as f:
    abi = json.load(f)
with open("contract_address.txt") as f:
    addr = f.read().strip()

contract = w3.eth.contract(address=addr, abi=abi)

# Example: prepare parameters
file_id = "file123"   # string id
sha512_hex = hashlib.sha512(b"example file content").hexdigest()
part1_hex = "0x" + sha512_hex[:64]
part2_hex = "0x" + sha512_hex[64:]

# Merkle root (32 bytes)
merkle_root = Web3.to_hex(Web3.keccak(text="merkle-demo"))

# 1) call uploadFile (transact)
tx = contract.functions.uploadFile(
    file_id,
    merkle_root,
    Web3.to_bytes(hexstr=part1_hex),
    Web3.to_bytes(hexstr=part2_hex)
).transact({"from": acct})
receipt = w3.eth.wait_for_transaction_receipt(tx)
print("uploadFile tx mined:", receipt.transactionHash.hex())

# 2) call logAccess
tx2 = contract.functions.logAccess(file_id, "DOWNLOAD", True).transact({"from": acct})
rec2 = w3.eth.wait_for_transaction_receipt(tx2)
print("logAccess tx mined:", rec2.transactionHash.hex())

# 3) call view function
root_on_chain = contract.functions.getFileMerkleRoot(file_id).call()
print("Merkle root on chain:", root_on_chain.hex())
