import json
from web3 import Web3
from solcx import compile_standard, install_solc
import pathlib

# 1) connect to Ganache
RPC = "http://127.0.0.1:7545"   # adjust if Ganache shows other URL
w3 = Web3(Web3.HTTPProvider(RPC))
assert w3.is_connected(), "Cannot connect to Ganache at " + RPC

# 2) read contract
contract_path = pathlib.Path("SecureLockerAudit.sol").read_text()

# 3) install solc and compile
install_solc("0.8.0")
compiled = compile_standard({
    "language": "Solidity",
    "sources": {"SecureLockerAudit.sol": {"content": contract_path}},
    "settings": {
        "outputSelection": {"*": {"*": ["abi", "evm.bytecode"]}}
    }
}, solc_version="0.8.0")

contract_data = compiled["contracts"]["SecureLockerAudit.sol"]["SecureLockerAudit"]
bytecode = contract_data["evm"]["bytecode"]["object"]
abi = contract_data["abi"]

# 4) prepare deploy transaction
acct = w3.eth.accounts[0]
SecureLocker = w3.eth.contract(abi=abi, bytecode=bytecode)

# Build transaction
tx_hash = SecureLocker.constructor().transact({"from": acct})
tx_receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
print("Contract deployed at:", tx_receipt.contractAddress)

# Save ABI & address
with open("contract_abi.json", "w") as f:
    json.dump(abi, f, indent=2)
with open("contract_address.txt", "w") as f:
    f.write(tx_receipt.contractAddress)

print("ABI saved → contract_abi.json")
print("Address saved → contract_address.txt")
