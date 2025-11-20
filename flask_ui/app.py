# app.py (fixed)

import os
import json
import pathlib
import tempfile
import hashlib
from datetime import datetime, timedelta
from io import BytesIO

from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect, url_for, flash, send_file
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash

from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, login_required, login_user, logout_user, current_user, UserMixin
)

from web3 import Web3

# Crypto
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.SecretSharing import Shamir

# Azure
from azure.storage.blob import (
    BlobServiceClient, generate_blob_sas, BlobSasPermissions
)

# --------------------------
# Load environment
# --------------------------
load_dotenv()

FLASK_SECRET = os.getenv("FLASK_SECRET", "dev-secret")
GANACHE_RPC = os.getenv("GANACHE_RPC", "http://127.0.0.1:7545")
AZURE_CONN_STR = os.getenv("AZURE_STORAGE_CONNECTION_STRING")
AZURE_CONTAINER_NAME = os.getenv("AZURE_CONTAINER_NAME", "secure-locker")

THRESHOLD = int(os.getenv("KEYSHARES_THRESHOLD", "2"))
TOTAL_SHARES = int(os.getenv("KEYSHARES_TOTAL", "3"))

# --------------------------
# Flask + DB + Login setup
# --------------------------
app = Flask(__name__)
app.secret_key = FLASK_SECRET

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///db.sqlite3"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.init_app(app)


# --------------------------
# Models
# --------------------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(300), nullable=False)
    role = db.Column(db.String(20), default="user")


class StoredFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.String(80), unique=True, nullable=False)
    filename = db.Column(db.String(300), nullable=False)
    enc_blob_path = db.Column(db.String(400), nullable=False)
    uploaded_by = db.Column(db.String(120), nullable=False)
    tx_hash = db.Column(db.String(120))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


# --------------------------
# Login loader
# --------------------------
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# --------------------------
# Web3 / Contract init  (FIXED)
# --------------------------
w3 = Web3(Web3.HTTPProvider(GANACHE_RPC))

contract = None
contract_address = None


artifact_path = pathlib.Path(__file__).parent.parent / "locker_chain" / "build" / "contracts" / "SecureLockerAudit.json"
print("Looking for contract artifact at:", artifact_path)

if artifact_path.exists():
    try:
        artifact = json.loads(artifact_path.read_text())
        abi = artifact.get("abi")
        networks = artifact.get("networks", {})

        # Prefer common Ganache IDs
        net_id = None
        if "5777" in networks:
            net_id = "5777"
        elif "1337" in networks:
            net_id = "1337"
        elif len(networks) > 0:
            # fall back to first network available
            net_id = next(iter(networks.keys()))

        if net_id:
            net_entry = networks.get(net_id, {})
            contract_address = net_entry.get("address")
            if contract_address and abi:
                try:
                    contract = w3.eth.contract(address=contract_address, abi=abi)
                    print(f"Loaded contract. network={net_id} address={contract_address}")
                except Exception as e:
                    print("Failed to instantiate contract:", e)
            else:
                print("Artifact found but missing address or abi. Did you migrate the contract?")
        else:
            print("No networks found in artifact. Run truffle migrate.")
    except Exception as e:
        print("Error reading artifact:", e)
else:
    print("Contract artifact not found at", artifact_path)
    print("Make sure you run `truffle migrate --reset` from locker_chain and that the build file exists.")


# --------------------------
# Azure Blob init
# --------------------------
blob_service = None
container_client = None
if AZURE_CONN_STR:
    try:
        blob_service = BlobServiceClient.from_connection_string(AZURE_CONN_STR)
        container_client = blob_service.get_container_client(AZURE_CONTAINER_NAME)
        # attempt to create container if not exists (safe)
        try:
            container_client.create_container()
        except Exception:
            pass
    except Exception as e:
        print("Azure init failed:", e)
else:
    print("Warning: AZURE_STORAGE_CONNECTION_STRING not set")


# --------------------------
# Helpers: AES-GCM and Shamir
# --------------------------
def encrypt_bytes_aes_gcm(plaintext: bytes):
    key = get_random_bytes(32)  # AES-256
    nonce = get_random_bytes(12)  # GCM nonce
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return key, nonce, ciphertext + tag


def decrypt_bytes_aes_gcm(key: bytes, nonce: bytes, ciphertext_with_tag: bytes):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    return cipher.decrypt_and_verify(ciphertext, tag)


def split_key_shares(key_32: bytes, threshold: int = THRESHOLD, total: int = TOTAL_SHARES):
    if len(key_32) != 32:
        raise ValueError("Key must be 32 bytes")
    part1 = key_32[:16]
    part2 = key_32[16:]
    shares1 = Shamir.split(threshold, total, part1)
    shares2 = Shamir.split(threshold, total, part2)
    combined = []
    for i in range(total):
        idx1, s1 = shares1[i]
        idx2, s2 = shares2[i]
        combined_share = s1 + s2
        combined.append((idx1, combined_share))
    return combined


def reconstruct_key_from_shares(shares):
    if len(shares) < THRESHOLD:
        raise ValueError(f"Need at least {THRESHOLD} shares")
    part1_shares = [(idx, s[:16]) for idx, s in shares[:THRESHOLD]]
    part2_shares = [(idx, s[16:]) for idx, s in shares[:THRESHOLD]]
    p1 = Shamir.combine(part1_shares)
    p2 = Shamir.combine(part2_shares)
    return p1 + p2


# --------------------------
# Azure SAS generator
# --------------------------
def generate_download_sas(blob_name: str, minutes_valid: int = 15):
    if not blob_service:
        raise RuntimeError("Azure not configured")
    account_name = blob_service.account_name
    account_key = blob_service.credential.account_key
    sas = generate_blob_sas(
        account_name=account_name,
        container_name=AZURE_CONTAINER_NAME,
        blob_name=blob_name,
        account_key=account_key,
        permission=BlobSasPermissions(read=True),
        expiry=datetime.utcnow() + timedelta(minutes=minutes_valid)
    )
    return f"https://{account_name}.blob.core.windows.net/{AZURE_CONTAINER_NAME}/{blob_name}?{sas}"


# --------------------------
# Template globals
# --------------------------
@app.context_processor
def inject_globals():
    return {
        "user": current_user,
        "w3": w3,
        "contract_address": contract_address,
        "AZURE_CONTAINER_NAME": AZURE_CONTAINER_NAME
    }


# --------------------------
# Routes: auth
# --------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if User.query.filter_by(username=username).first():
            flash("Username already exists", "error")
            return redirect(url_for("register"))
        user = User(username=username, password=generate_password_hash(password))
        db.session.add(user)
        db.session.commit()
        flash("Registered. Please login.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            login_user(user)
            flash("Logged in", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid credentials", "error")
    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("Logged out", "success")
    return redirect(url_for("login"))


# --------------------------
# Index / Dashboard
# --------------------------
@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "admin":
        return render_template("dashboard_admin.html", user=current_user)
    # user view - list their files
    files = StoredFile.query.filter_by(uploaded_by=current_user.username).order_by(StoredFile.timestamp.desc()).all()
    return render_template("dashboard_user.html", user=current_user, files=files)


@app.route("/upload_page")
@login_required
def upload_page():
    return render_template("upload_page.html", user=current_user)


# --------------------------
# Upload: encrypt, split key, upload to Azure, record on-chain & DB
# --------------------------
@app.route("/upload", methods=["POST"])
@login_required
def upload():
    if "file" not in request.files:
        flash("No file part", "error")
        return redirect(url_for("upload_page"))
    file = request.files["file"]
    if file.filename == "":
        flash("No selected file", "error")
        return redirect(url_for("upload_page"))

    filename = secure_filename(file.filename)
    data = file.read()

    # Encrypt
    try:
        key, nonce, ciphertext_with_tag = encrypt_bytes_aes_gcm(data)
    except Exception as e:
        flash(f"Encryption failed: {e}", "error")
        return redirect(url_for("upload_page"))

    # Split key
    try:
        shares = split_key_shares(key, THRESHOLD, TOTAL_SHARES)
    except Exception as e:
        flash(f"Key splitting failed: {e}", "error")
        return redirect(url_for("upload_page"))

    # Upload encrypted blob (store nonce + ciphertext)
    enc_blob_name = f"enc/{filename}"
    try:
        blob_client = container_client.get_blob_client(enc_blob_name)
        blob_client.upload_blob(nonce + ciphertext_with_tag, overwrite=True)
    except Exception as e:
        flash(f"Azure encrypted upload failed: {e}", "error")
        return redirect(url_for("upload_page"))


    file_hash_full = hashlib.sha512(ciphertext_with_tag).hexdigest()  # 128 hex chars
    file_id = file_hash_full[:32]  # string key used by contract

    # Upload key shares to Azure under keys/{file_id}_share_{i}
    share_hashes = {}
    for idx, share_bytes in shares:
        share_blob_name = f"keys/{file_id}_share_{idx}"
        try:
            sc = container_client.get_blob_client(share_blob_name)
            sc.upload_blob(share_bytes, overwrite=True)
        except Exception as e:
            flash(f"Failed to upload key share {idx}: {e}", "error")
            return redirect(url_for("upload_page"))
        share_hashes[idx] = hashlib.sha512(share_bytes).hexdigest()

    merkle_root = w3.keccak(ciphertext_with_tag) if w3 else None  # bytes32
    # Split the SHA-512 (128 hex chars => 64 bytes) into two 32-byte parts
    file_hash_bytes = bytes.fromhex(file_hash_full)  # 64 bytes
    file_hash_part1 = file_hash_bytes[:32]  # 32 bytes
    file_hash_part2 = file_hash_bytes[32:]  # 32 bytes

    tx_hash_hex = None
    if contract:
        try:
            acct = w3.eth.accounts[0]
            tx = contract.functions.uploadFile(
                file_id,               # string
                merkle_root,           # bytes32
                file_hash_part1,       # bytes32
                file_hash_part2        # bytes32
            ).transact({"from": acct})
            rec = w3.eth.wait_for_transaction_receipt(tx)
            tx_hash_hex = tx.hex()
            print("Transaction sent, tx:", tx_hash_hex)
        except Exception as e:
            # do not fail overall flow for blockchain issues
            flash(f"Warning: blockchain tx failed: {e}", "warning")
            print("Blockchain tx failed:", e)
    else:
        print("Contract not loaded - skipping blockchain record")

    # Save metadata to DB
    stored = StoredFile(
        file_id=file_id,
        filename=filename,
        enc_blob_path=enc_blob_name,
        uploaded_by=current_user.username,
        tx_hash=tx_hash_hex
    )
    db.session.add(stored)
    db.session.commit()

    flash("File encrypted & uploaded (key shares stored).", "success")
    return redirect(url_for("dashboard"))


# --------------------------
# Download: reconstruct and decrypt
# --------------------------
@app.route("/download/<file_id>")
@login_required
def download(file_id):
    record = StoredFile.query.filter_by(file_id=file_id).first()
    if not record:
        flash("File not found.", "error")
        return redirect(url_for("dashboard"))

    # Get encrypted blob
    try:
        blob = container_client.get_blob_client(record.enc_blob_path)
        enc_data = blob.download_blob().readall()
    except Exception as e:
        flash(f"Azure download failed: {e}", "error")
        return redirect(url_for("dashboard"))

    nonce = enc_data[:12]
    ciphertext_with_tag = enc_data[12:]

    # Fetch at least THRESHOLD key shares
    shares = []
    for i in range(1, TOTAL_SHARES + 1):
        try:
            share_blob_name = f"keys/{file_id}_share_{i}"
            sblob = container_client.get_blob_client(share_blob_name)
            sb = sblob.download_blob().readall()
            shares.append((i, sb))
            if len(shares) >= THRESHOLD:
                break
        except Exception:
            continue

    if len(shares) < THRESHOLD:
        flash("Not enough key shares available.", "error")
        return redirect(url_for("dashboard"))

    # Reconstruct key & decrypt
    try:
        key = reconstruct_key_from_shares(shares)
        plaintext = decrypt_bytes_aes_gcm(key, nonce, ciphertext_with_tag)
    except Exception as e:
        flash(f"Decryption failed: {e}", "error")
        return redirect(url_for("dashboard"))

    # Stream back to user
    return send_file(BytesIO(plaintext), as_attachment=True, download_name=record.filename)


# --------------------------
# Azure files explorer (admin)
# --------------------------
@app.route("/azure_files")
@login_required
def azure_files():
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("dashboard"))

    files = []

    try:
        for blob in container_client.list_blobs():
            # Only show encrypted user-uploaded files (not Shamir key shares)
            if not blob.name.startswith("enc/"):
                continue  # Skip key shares

            # Find DB record for this file
            record = StoredFile.query.filter_by(enc_blob_path=blob.name).first()

            username = record.uploaded_by if record else "Unknown"
            timestamp = record.timestamp if record else "N/A"

            # Generate SAS URL
            try:
                sas = generate_download_sas(blob.name)
            except:
                sas = None

            files.append({
    "blob_name": blob.name,
    "original_name": record.filename,
    "uploaded_by": record.uploaded_by,
    "timestamp": record.timestamp,
    "size": getattr(blob, "size", "unknown"),
    "url": sas
})
    except Exception as e:
        flash(f"Azure listing error: {e}", "error")

    return render_template("azure_files.html", files=files, user=current_user)




# --------------------------
# Records (blockchain events)
# --------------------------
@app.route("/records")
@login_required
def records():
    if not contract:
        flash("Contract not loaded", "warning")
        # still show DB records
        rows = StoredFile.query.order_by(StoredFile.timestamp.desc()).all()
        return render_template("records.html", rows=rows, user=current_user)

    try:
        events = contract.events.FileUploaded.create_filter(from_block=0).get_all_entries()
    except Exception as e:
        flash(f"Error reading events: {e}", "error")
        events = []

    rows = []
    for e in events:
        args = e["args"]
        # event signature in solidity: FileUploaded(string fileId, address indexed owner, bytes32 merkleRoot)
        rows.append({
            "fileId": args.get("fileId"),
            "merkleRoot": args.get("merkleRoot").hex() if isinstance(args.get("merkleRoot"), (bytes, bytearray)) else str(args.get("merkleRoot")),
            "owner": args.get("owner"),
            "timestamp": args.get("uploadTime", e.get("blockNumber")),  # uploadTime not present in event, fallback blockNumber
            "tx": e["transactionHash"].hex()
        })

    return render_template("records.html", rows=rows, user=current_user)


# --------------------------
# Analytics (admin)
# --------------------------
@app.route("/analytics")
@login_required
def analytics():
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("dashboard"))

    azure_count = 0
    try:
        azure_count = len(list(container_client.list_blobs()))
    except Exception:
        azure_count = 0

    chain_count = 0
    if contract:
        try:
            chain_events = contract.events.FileUploaded.create_filter(from_block=0).get_all_entries()
            chain_count = len(chain_events)
        except Exception:
            chain_count = 0

    users_count = User.query.count()
    files_count = StoredFile.query.count()

    return render_template(
        "analytics.html",
        user=current_user,
        azure_count=azure_count,
        chain_count=chain_count,
        users_count=users_count,
        files_count=files_count
    )


# --------------------------
# Verify (upload local file -> compare with chain)
# --------------------------
@app.route("/verify", methods=["GET", "POST"])
@login_required
def verify():
    message = None
    result = None
    stored_merkle_hex = None
    computed_hash = None

    if request.method == "POST":

        # -------------------------------
        # CASE 1: USER ENTERED FILENAME
        # -------------------------------
        filename = request.form.get("filename")
        if filename and filename.strip() != "":
            filename = secure_filename(filename)
            enc_blob_name = f"enc/{filename}"

            # Check in DB first
            record = StoredFile.query.filter_by(filename=filename).first()

            if not record:
                return render_template(
                    "verify.html",
                    result="❌ File NOT FOUND in database",
                    user=current_user
                )

            # Check in Azure
            try:
                blob_client = container_client.get_blob_client(enc_blob_name)
                enc_data = blob_client.download_blob().readall()

                message = f"File exists in Azure container: {enc_blob_name}"
            except Exception as e:
                return render_template(
                    "verify.html",
                    result="❌ File NOT FOUND in Azure storage",
                    message=str(e),
                    user=current_user
                )

            # Recompute merkle root
            nonce = enc_data[:12]
            ciphertext = enc_data[12:]
            computed_merkle = Web3.keccak(ciphertext).hex()

            # Fetch merkle from blockchain using file_id
            try:
                stored_merkle = contract.functions.getFileMerkleRoot(record.file_id).call()
                stored_merkle_hex = Web3.to_hex(stored_merkle)
            except Exception as e:
                return render_template(
                    "verify.html",
                    result="❌ Blockchain lookup failed",
                    message=str(e),
                    user=current_user
                )

            if stored_merkle_hex == computed_merkle:
                result = "✅ VERIFIED — File exists in Azure + matches Blockchain"
            else:
                result = "⚠️ WARNING — File found but HASH does not match blockchain"

            return render_template(
                "verify.html",
                result=result,
                message=message,
                stored_merkle=stored_merkle_hex,
                computed_hash=computed_merkle,
                user=current_user
            )

        # ----------------------------------------
        # CASE 2: USER UPLOADED ORIGINAL FILE
        # ----------------------------------------
        if "file" in request.files:
            file = request.files["file"]
            if file.filename == "":
                return render_template(
                    "verify.html",
                    result="❌ No file selected.",
                    user=current_user
                )

            filename = secure_filename(file.filename)
            original_bytes = file.read()

            # Compute SHA512 of original
            computed_hash = hashlib.sha512(original_bytes).hexdigest()

            # Re-encrypt to compute file_id
            try:
                key, nonce, ciphertext = encrypt_bytes_aes_gcm(original_bytes)
            except Exception as e:
                return render_template(
                    "verify.html",
                    result="❌ Encryption error",
                    message=str(e),
                    user=current_user
                )

            file_id = hashlib.sha512(ciphertext).hexdigest()[:32]

            # Check DB
            record = StoredFile.query.filter_by(file_id=file_id).first()
            if not record:
                return render_template(
                    "verify.html",
                    result="❌ File NOT FOUND. This file was never uploaded.",
                    computed_hash=computed_hash,
                    user=current_user
                )

            # Fetch merkle from chain
            try:
                stored_merkle = contract.functions.getFileMerkleRoot(file_id).call()
                stored_merkle_hex = Web3.to_hex(stored_merkle)
            except Exception as e:
                return render_template(
                    "verify.html",
                    result="❌ Blockchain lookup failed",
                    message=str(e),
                    user=current_user
                )

            # Recompute merkle
            local_merkle = Web3.keccak(ciphertext).hex()

            if stored_merkle_hex == local_merkle:
                result = "✅ VERIFIED — original file matches blockchain"
            else:
                result = "❌ MISMATCH — original file does NOT match blockchain"

            return render_template(
                "verify.html",
                result=result,
                computed_hash=computed_hash,
                stored_merkle=stored_merkle_hex,
                user=current_user
            )

        # If neither file nor filename was given
        return render_template(
            "verify.html",
            result="❌ Enter filename OR upload file to verify",
            user=current_user
        )

    return render_template("verify.html", user=current_user)



# --------------------------
# Admin: users
# --------------------------
@app.route("/admin/users")
@login_required
def admin_users():
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("dashboard"))
    users = User.query.all()
    return render_template("admin_users.html", users=users, user=current_user)


@app.route("/admin/make_admin/<int:user_id>")
@login_required
def make_admin(user_id):
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("dashboard"))
    u = User.query.get_or_404(user_id)
    u.role = "admin"
    db.session.commit()
    flash(f"{u.username} is now admin", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/delete_user/<int:user_id>")
@login_required
def delete_user(user_id):
    if current_user.role != "admin":
        flash("Admin only", "error")
        return redirect(url_for("admin_users"))
    u = User.query.get_or_404(user_id)
    if u.username == current_user.username:
        flash("You cannot delete yourself", "error")
        return redirect(url_for("admin_users"))
    db.session.delete(u)
    db.session.commit()
    flash(f"Deleted {u.username}", "success")
    return redirect(url_for("admin_users"))


# --------------------------
# Startup: create DB + default admin
# --------------------------
with app.app_context():
    db.create_all()
    if not User.query.filter_by(username="admin").first():
        admin_user = User(username="admin", password=generate_password_hash("admin123"), role="admin")
        db.session.add(admin_user)
        db.session.commit()
        print("Default admin created: admin / admin123")


# --------------------------
# Run
# --------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
