# Password Manager

A local password vault that encrypts saved credentials with a key derived from your master password.

## Features

- Encrypted local storage
- Add, retrieve, list, and delete entries
- No network access or account required

## Tech stack

Python 3.10+ and `cryptography`.

## Installation

```console
python -m pip install -r requirements.txt
```

## Usage

```console
python main.py init
python main.py add example.com alice
python main.py get example.com
```

The master password is requested interactively and is never stored.

## How it works

PBKDF2-HMAC-SHA256 derives an encryption key from the master password and a random salt. Fernet encrypts the complete vault before it is written to disk.

## Project structure

```text
main.py
tests/
```

## Running the tests

```console
python -m pytest
```

## Possible improvements

- Add a secure clipboard integration
- Add configurable key-derivation parameters

## License (MIT)

See [LICENSE](LICENSE).
