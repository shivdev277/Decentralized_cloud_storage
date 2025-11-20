from azure.storage.blob import BlobServiceClient
import os

# Load environment variables manually (if not automatically loaded)
from dotenv import load_dotenv
load_dotenv()

conn = os.getenv("AZURE_STORAGE_CONNECTION_STRING")
container_name = os.getenv("AZURE_CONTAINER_NAME")

print("Using container:", container_name)
print("Connecting to Azure...")

try:
    blob_service = BlobServiceClient.from_connection_string(conn)
    container_client = blob_service.get_container_client(container_name)
except Exception as e:
    print("❌ Azure connection failed:", e)
    exit()

print("\nListing blobs in Azure:")
try:
    for blob in container_client.list_blobs():
        print(" -", blob.name)
except Exception as e:
    print("❌ Error listing blobs:", e)
