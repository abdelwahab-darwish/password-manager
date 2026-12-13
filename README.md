# Secure Password Manager (CLI Vault)

A CLI-based password manager that stores credentials in an **AES-256-GCM** encrypted
SQLite database. The master password is never stored — it derives the encryption key
via **Argon2id**. Includes a **HaveIBeenPwned** breach-check and a clipboard helper
that auto-clears after 30 seconds.

---

## Setup

```bash
# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

---

## Usage

### Initialise a new vault
```bash
python vault.py init
```

### Add a credential
```bash
python vault.py add
python vault.py add --site github.com --username alice@example.com
```

### List all credentials (passwords hidden)
```bash
python vault.py list
```

### Retrieve a credential by ID
```bash
python vault.py get --id 1
python vault.py get --id 1 --copy   # copies password to clipboard, clears after 30 s
```

### Search by site name (partial match)
```bash
python vault.py search --site git
```

### Update a credential
```bash
python vault.py update --id 1
python vault.py update --id 1 --site newsite.com --username newuser
```

### Delete a credential
```bash
python vault.py delete --id 1
```

### HaveIBeenPwned breach check
```bash
# Check a stored credential's password
python vault.py check --id 1

# Check an arbitrary password (no vault unlock needed)
python vault.py check --password "MyP@ssw0rd"
```

### Use a custom vault file
```bash
python vault.py --db /path/to/my.db list
```

---

## Security Design

| Concern | Approach |
|---|---|
| Key derivation | Argon2id (time=3, mem=64 MiB, p=4) |
| Encryption | AES-256-GCM with a random 96-bit nonce per entry |
| Master password storage | Never stored — only a verification blob |
| Breach check privacy | k-anonymity (only first 5 SHA-1 hex chars sent) |
| Clipboard safety | Auto-cleared after 30 seconds |

---

## Run Tests

```bash
python tests.py
```
