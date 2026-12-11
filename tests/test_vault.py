"""Tests for encrypted vault operations."""

import pytest

from main import Vault, VaultError


def test_credentials_round_trip_and_file_is_encrypted(tmp_path):
    """Credentials survive reopening without appearing in plaintext on disk."""
    path = tmp_path / "vault.json"
    vault = Vault.create(path, "a-strong-master-password")
    vault.add("example.test", "alice", "hidden-password")

    reopened = Vault.open(path, "a-strong-master-password")

    assert reopened.get("example.test") == {
        "username": "alice",
        "password": "hidden-password",
    }
    assert "hidden-password" not in path.read_text(encoding="utf-8")


def test_wrong_master_password_is_rejected(tmp_path):
    """A vault cannot be opened with a different master password."""
    path = tmp_path / "vault.json"
    Vault.create(path, "a-strong-master-password")

    with pytest.raises(VaultError, match="incorrect"):
        Vault.open(path, "another-master-password")


def test_delete_removes_service_and_missing_entry_is_reported(tmp_path):
    """Deleting a service persists and later reads fail clearly."""
    path = tmp_path / "vault.json"
    vault = Vault.create(path, "a-strong-master-password")
    vault.add("example.test", "alice", "hidden-password")
    vault.delete("example.test")

    assert Vault.open(path, "a-strong-master-password").list_services() == []
    with pytest.raises(VaultError, match="No entry"):
        vault.get("example.test")
