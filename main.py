"""A small encrypted, local password vault."""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 310_000


class VaultError(ValueError):
    """Raised when a vault is unavailable or cannot be decrypted."""


def _derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a Fernet key from a master password and random salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


class Vault:
    """Encrypted storage for one credential per service."""

    def __init__(self, path: Path, salt: bytes, key: bytes, entries: dict[str, Any]):
        self.path = path
        self._salt = salt
        self._key = key
        self._entries = entries

    @classmethod
    def create(cls, path: Path, master_password: str) -> Vault:
        """Create an empty vault, refusing to overwrite an existing file."""
        if path.exists():
            raise VaultError(f"Vault already exists: {path}")
        salt = secrets.token_bytes(16)
        vault = cls(path, salt, _derive_key(master_password, salt), {})
        vault._save()
        return vault

    @classmethod
    def open(cls, path: Path, master_password: str) -> Vault:
        """Read and decrypt an existing vault."""
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
            salt = base64.b64decode(envelope["salt"], validate=True)
            key = _derive_key(master_password, salt)
            plaintext = Fernet(key).decrypt(envelope["data"].encode("ascii"))
            entries = json.loads(plaintext.decode("utf-8"))
        except FileNotFoundError:
            raise VaultError(f"Vault does not exist: {path}") from None
        except (InvalidToken, KeyError, TypeError, ValueError, UnicodeError) as error:
            raise VaultError("Master password is incorrect or the vault is damaged.") from error
        if not isinstance(entries, dict):
            raise VaultError("Vault contents are invalid.")
        return cls(path, salt, key, entries)

    def add(self, service: str, username: str, password: str) -> None:
        """Save or replace credentials for a service."""
        self._entries[service] = {"username": username, "password": password}
        self._save()

    def get(self, service: str) -> dict[str, str]:
        """Return credentials for a service."""
        try:
            entry = self._entries[service]
        except KeyError:
            raise VaultError(f"No entry for service: {service}") from None
        if not isinstance(entry, dict):
            raise VaultError(f"Entry is damaged: {service}")
        return entry

    def list_services(self) -> list[str]:
        """Return service names without revealing credentials."""
        return sorted(self._entries)

    def delete(self, service: str) -> None:
        """Delete a service entry."""
        if service not in self._entries:
            raise VaultError(f"No entry for service: {service}")
        del self._entries[service]
        self._save()

    def _save(self) -> None:
        """Encrypt the full vault and atomically replace its file."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        encrypted = Fernet(self._key).encrypt(
            json.dumps(self._entries, sort_keys=True).encode("utf-8")
        )
        envelope = {
            "salt": base64.b64encode(self._salt).decode("ascii"),
            "data": encrypted.decode("ascii"),
        }
        temporary_path = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary_path.write_text(json.dumps(envelope), encoding="utf-8")
        os.replace(temporary_path, self.path)


def _master_password(confirm: bool = False) -> str:
    """Read a master password without echoing it to the terminal."""
    password = getpass.getpass("Master password: ")
    if confirm:
        repeated = getpass.getpass("Repeat master password: ")
        if password != repeated:
            raise VaultError("The master passwords do not match.")
    if len(password) < 12:
        raise VaultError("Use a master password of at least 12 characters.")
    return password


def main() -> int:
    """Run the command-line interface."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--vault",
        type=Path,
        default=Path.home() / ".password-manager" / "vault.json",
        help="vault file location",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create a new encrypted vault")
    add_parser = commands.add_parser("add", help="add or replace credentials")
    add_parser.add_argument("service")
    add_parser.add_argument("username")
    get_parser = commands.add_parser("get", help="retrieve credentials")
    get_parser.add_argument("service")
    list_parser = commands.add_parser("list", help="list saved services")
    delete_parser = commands.add_parser("delete", help="delete saved credentials")
    delete_parser.add_argument("service")
    args = parser.parse_args()

    try:
        if args.command == "init":
            Vault.create(args.vault, _master_password(confirm=True))
            print(f"Created vault: {args.vault}")
            return 0
        vault = Vault.open(args.vault, _master_password())
        if args.command == "add":
            password = getpass.getpass("Account password: ")
            vault.add(args.service, args.username, password)
            print(f"Saved {args.service}.")
        elif args.command == "get":
            entry = vault.get(args.service)
            print(f"Username: {entry['username']}\nPassword: {entry['password']}")
        elif args.command == "list":
            for service in vault.list_services():
                print(service)
        elif args.command == "delete":
            vault.delete(args.service)
            print(f"Deleted {args.service}.")
    except VaultError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
