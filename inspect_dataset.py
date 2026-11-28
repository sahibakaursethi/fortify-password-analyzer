
import pandas as pd
import os

file_path = "data/pwlds_full.csv"

if not os.path.exists(file_path):
    print("Dataset not found!")
    exit()

print("Dataset found!")

df = pd.read_csv(file_path, nrows=5)

print("\nColumn names:")
print(df.columns.tolist())

print("\nFirst five rows (passwords hidden):")
safe_df = df.copy()

password_col = next((col for col in safe_df.columns if col.lower() == "password"), None)

if password_col:
    safe_df[password_col] = safe_df[password_col].astype(str).str.len().astype(str) + " characters"

print(safe_df)

print("\nData types:")
print(df.dtypes)
