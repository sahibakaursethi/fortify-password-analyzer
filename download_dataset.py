
from huggingface_hub import hf_hub_download
import os

# Dataset information
REPO_ID = "InfinitodeLTD/PWLDS"
FILE_NAME = "pwlds_full.csv"

# Local download directory
DOWNLOAD_DIR = "data"

os.makedirs(DOWNLOAD_DIR, exist_ok=True)

print("Starting dataset download...")

file_path = hf_hub_download(
    repo_id=REPO_ID,
    filename=FILE_NAME,
    repo_type="dataset",
    local_dir=DOWNLOAD_DIR
)

print("\nDataset downloaded successfully!")
print("Location:", file_path)
