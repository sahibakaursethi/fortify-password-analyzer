
import os
import json
import base64
import uuid

from pathlib import Path

from argon2.low_level import (
    hash_secret_raw,
    Type
)

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_VERSION = 1

MEMORY_COST = 19456       # 19 MiB
TIME_COST = 2             # 2 iterations
PARALLELISM = 1

KEY_LENGTH = 32           # 256 bits
SALT_LENGTH = 16          # 128 bits
NONCE_LENGTH = 12         # 96 bits

AAD_PREFIX = b"PasswordStrengthAnalyzerVault:v1"

def encode_data(data):

    return base64.b64encode(data).decode("utf-8")


def decode_data(data):

    return base64.b64decode(data, validate=True)


def derive_key(master_password, salt):

    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password cannot be empty.")

    key = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=TIME_COST,
        memory_cost=MEMORY_COST,
        parallelism=PARALLELISM,
        hash_len=KEY_LENGTH,
        type=Type.ID
    )

    return key

class PasswordVault:

    def __init__(self, vault_path, key, entries=None, salt=None):

        self.vault_path = Path(vault_path)
        self._key = key
        self._salt = salt

        self.entries = entries if entries is not None else []

    @classmethod
    def create(cls, vault_path, master_password):

        path = Path(vault_path)

        if path.exists():
            raise FileExistsError(
                "Vault already exists. Choose another path."
            )

        if len(master_password) < 12:
            raise ValueError(
                "Use a master password of at least 12 characters."
            )

        path.parent.mkdir(parents=True, exist_ok=True)

        salt = os.urandom(SALT_LENGTH)

        key = derive_key(master_password, salt)

        vault = cls(
            vault_path=path,
            key=key,
            entries=[],
            salt=salt
        )

        vault.save()

        return vault

    @classmethod
    def unlock(cls, vault_path, master_password):

        path = Path(vault_path)

        if not path.exists():
            raise FileNotFoundError("Vault does not exist.")

        try:

            with open(path, "r", encoding="utf-8") as file:
                stored_data = json.load(file)

            if stored_data["version"] != VAULT_VERSION:
                raise ValueError("Unsupported vault version.")

            kdf = stored_data["kdf"]

            if kdf != {
                "algorithm": "Argon2id",
                "memory_cost": MEMORY_COST,
                "time_cost": TIME_COST,
                "parallelism": PARALLELISM
            }:
                raise ValueError("Unsupported KDF configuration.")

            salt = decode_data(stored_data["salt"])
            nonce = decode_data(stored_data["nonce"])
            ciphertext = decode_data(stored_data["ciphertext"])

            if len(salt) != SALT_LENGTH:
                raise ValueError("Invalid vault salt.")

            if len(nonce) != NONCE_LENGTH:
                raise ValueError("Invalid encryption nonce.")

            key = derive_key(master_password, salt)

            aad = AAD_PREFIX + salt

            aes = AESGCM(key)

            decrypted_data = aes.decrypt(
                nonce,
                ciphertext,
                aad
            )

            entries = json.loads(
                decrypted_data.decode("utf-8")
            )

            if not isinstance(entries, list):
                raise ValueError("Invalid vault contents.")

            return cls(
                vault_path=path,
                key=key,
                entries=entries,
                salt=salt
            )

        except Exception as error:

            if isinstance(error, ValueError) and str(error).startswith(
                "Unsupported"
            ):
                raise

            if isinstance(error, FileNotFoundError):
                raise

            raise ValueError(
                "Unable to unlock vault. Check your master password "
                "or verify that the vault is not corrupted."
            ) from error

    def save(self):

        plaintext = json.dumps(
            self.entries
        ).encode("utf-8")

        nonce = os.urandom(NONCE_LENGTH)

        aes = AESGCM(self._key)

        aad = AAD_PREFIX + self._salt

        ciphertext = aes.encrypt(
            nonce,
            plaintext,
            aad
        )

        stored_data = {
            "version": VAULT_VERSION,

            "kdf": {
                "algorithm": "Argon2id",
                "memory_cost": MEMORY_COST,
                "time_cost": TIME_COST,
                "parallelism": PARALLELISM
            },

            "salt": encode_data(self._salt),
            "nonce": encode_data(nonce),
            "ciphertext": encode_data(ciphertext)
        }

        self.vault_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temp_path = self.vault_path.with_name(
            self.vault_path.name + ".tmp"
        )

        try:

            with open(temp_path, "w", encoding="utf-8") as file:

                json.dump(stored_data, file)

                file.flush()
                os.fsync(file.fileno())

            os.replace(temp_path, self.vault_path)

        finally:

            if temp_path.exists():
                temp_path.unlink()

    def add_entry(
        self,
        website,
        username,
        password,
        notes=""
    ):

        if not website.strip():
            raise ValueError("Website cannot be empty.")

        if not password:
            raise ValueError("Password cannot be empty.")

        entry = {

            "id": str(uuid.uuid4()),

            "website": website.strip(),

            "username": username.strip(),

            "password": password,

            "notes": notes.strip()
        }

        self.entries.append(entry)

        self.save()

        return entry["id"]
    
    def get_entries(self):

        return [entry.copy() for entry in self.entries]

    def search_entries(self, query):

        query = query.lower()

        return [
            entry.copy()
            for entry in self.entries
            if query in entry["website"].lower()
            or query in entry["username"].lower()
        ]

    def update_entry(
        self,
        entry_id,
        website=None,
        username=None,
        password=None,
        notes=None
    ):

        for entry in self.entries:

            if entry["id"] == entry_id:

                if website is not None:
                    entry["website"] = website.strip()

                if username is not None:
                    entry["username"] = username.strip()

                if password is not None:
                    entry["password"] = password

                if notes is not None:
                    entry["notes"] = notes.strip()

                self.save()

                return True

        return False

    def delete_entry(self, entry_id):

        original_length = len(self.entries)

        self.entries = [
            entry
            for entry in self.entries
            if entry["id"] != entry_id
        ]

        if len(self.entries) == original_length:
            return False

        self.save()

        return True

    def lock(self):

        self.entries.clear()

        self._key = None
        self._salt = None
