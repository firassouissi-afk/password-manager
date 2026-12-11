# Password Manager

Password Manager keeps credentials in a local encrypted vault protected by a master password. It is useful for a small offline credential collection when you want storage that does not depend on a hosted account or network service.

## Features

- Encrypted local storage
- Add, retrieve, list, and delete entries
- Random per-vault salt and PBKDF2-HMAC-SHA256 key derivation
- No network access or account required
- Configurable vault-file location

## Tech stack

Python 3.10+ and `cryptography`.

## Installation

```console
python -m pip install -r requirements.txt
```

Python 3.10 or later is required.

## Usage

```console
python main.py init
python main.py add example.com alice
python main.py get example.com
python main.py list
python main.py delete example.com
```

Each command prompts for the master password without echoing it. `add` also prompts for the account password. The default vault is `~/.password-manager/vault.json`; pass `--vault PATH` before the command to select another file. Example output:

```text
$ python main.py list
Master password:
example.com
```

Keep a backup of the encrypted vault file. There is no password recovery mechanism: losing the master password makes the contents unrecoverable. Do not treat this learning project as a professionally audited password manager.

## How it works

PBKDF2-HMAC-SHA256 derives a Fernet key from the master password and a random 16-byte salt. Fernet encrypts the complete JSON vault before it is written to disk. Writes use a temporary sibling file and an atomic replacement so a partial write does not replace the previous vault.

## Project structure

```text
01-password-manager/
├── main.py
├── requirements.txt
└── tests/
    └── test_vault.py
```

## Running the tests

```console
python -m pytest
```

## Possible improvements

- Add a secure clipboard integration
- Add multiple accounts per service
- Add configurable key-derivation parameters and safer backup tooling

## License (MIT)

See [LICENSE](LICENSE).
