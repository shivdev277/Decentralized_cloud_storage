from azure.storage.blob import BlobServiceClient
import os

conn = os.getenv("AZURE_STORAGE_CONNECTION_STRING")
container = os.getenv("AZURE_CONTAINER_NAME")

blob_service = BlobServiceClient.from_connection_string(conn)
client = blob_service.get_container_client(container)

file_id = "5e3cd42188d2a038d1ec42b3cc6ec8f6"

for i in [1, 2, 3]:
    blob_name = f"keys/{file_id}_share_{i}"
    data = client.get_blob_client(blob_name).download_blob().readall()
    print(f"Share {i} length={len(data)} bytes, first 20 bytes = {data[:20].hex()}")


