#!/usr/bin/env python3
import argparse
import getpass
import sys
from pathlib import Path
from cryptography.exceptions import InvalidTag

import crypto_utils
import database
import hibp
import clipboard

DB_PATH = str(Path.home() / ".vault.db")
VERIFY_TEXT = "vault-ok"  # we encrypt this on init to verify the password later

# ── helpers ──────────────────────────────────────────────────────────────────

def open_db(path):
    conn = database.get_connection(path)
    database.setup(conn)
    return conn

def unlock(conn, master_pw):
    # re-derive the key and check it against the stored verification blob
    meta = database.load_meta(conn)
    if not meta:
        print("Vault not set up yet. Run: python vault.py init")
        sys.exit(1)

    key = crypto_utils.derive_key(master_pw, bytes(meta["salt"]))
    try:
        result = crypto_utils.decrypt(bytes(meta["verify_cipher"]), bytes(meta["verify_nonce"]), key)
    except InvalidTag:
        print("Wrong master password.")
        sys.exit(1)

    if result != VERIFY_TEXT:
        print("Wrong master password.")
        sys.exit(1)

    return key

def get_key(conn):
    # ask for master password and return the derived key
    pw = getpass.getpass("Master password: ")
    print("  Unlocking...")
    return unlock(conn, pw)

def print_table(rows):
    print(f"\n{'ID':<5} {'Site':<25} {'Username'}")
    print("-" * 50)
    for r in rows:
        print(f"{r['id']:<5} {r['site']:<25} {r['username']}")
    print()

# ── commands ──────────────────────────────────────────────────────────────────

def cmd_init(args):
    conn = open_db(args.db)
    if database.is_setup(conn):
        print("Vault already exists.")
        return

    # ask for a new master password
    while True:
        pw = getpass.getpass("Set master password: ")
        if len(pw) < 8:
            print("  Must be at least 8 characters.")
            continue
        if pw != getpass.getpass("Confirm: "):
            print("  Passwords don't match.")
            continue
        break

    salt = crypto_utils.generate_salt()
    key = crypto_utils.derive_key(pw, salt)

    # store a verification blob so we can check the password on future logins
    cipher, nonce = crypto_utils.encrypt(VERIFY_TEXT, key)
    database.save_meta(conn, salt, cipher, nonce)
    print("Vault created!")

def cmd_add(args):
    conn = open_db(args.db)
    key = get_key(conn)

    site = args.site or input("Site: ").strip()
    username = args.username or input("Username: ").strip()
    pw = getpass.getpass("Password (blank to generate one): ").strip()

    if not pw:
        import secrets, string
        chars = string.ascii_letters + string.digits + "!@#$%"
        pw = "".join(secrets.choice(chars) for _ in range(18))
        print(f"  Generated: {pw}")

    cipher, nonce = crypto_utils.encrypt(pw, key)
    row_id = database.add_entry(conn, site, username, cipher, nonce)
    print(f"Saved! (id={row_id})")

    if input("Check if this password was in a breach? [y/N] ").lower() == "y":
        run_breach_check(pw)

def cmd_list(args):
    conn = open_db(args.db)
    get_key(conn)  # just to verify the password — we don't need the key to list
    rows = database.get_all(conn)
    if not rows:
        print("Vault is empty.")
    else:
        print_table(rows)

def cmd_get(args):
    conn = open_db(args.db)
    key = get_key(conn)

    row = database.get_by_id(conn, args.id)
    if not row:
        print(f"No entry with id={args.id}")
        return

    try:
        pw = crypto_utils.decrypt(bytes(row["password"]), bytes(row["nonce"]), key)
    except InvalidTag:
        print("Decryption failed.")
        return

    print(f"\n  Site     : {row['site']}")
    print(f"  Username : {row['username']}")
    print(f"  Password : {pw}")

    if args.copy:
        clipboard.copy_and_clear(pw)

def cmd_search(args):
    conn = open_db(args.db)
    get_key(conn)
    rows = database.search_by_site(conn, args.site)
    if not rows:
        print(f"Nothing found for '{args.site}'")
    else:
        print_table(rows)

def cmd_update(args):
    conn = open_db(args.db)
    key = get_key(conn)

    row = database.get_by_id(conn, args.id)
    if not row:
        print(f"No entry with id={args.id}")
        return

    site = input(f"Site [{row['site']}]: ").strip() or row["site"]
    username = input(f"Username [{row['username']}]: ").strip() or row["username"]
    pw = getpass.getpass("New password (blank to keep current): ").strip()

    if pw:
        cipher, nonce = crypto_utils.encrypt(pw, key)
    else:
        cipher, nonce = bytes(row["password"]), bytes(row["nonce"])

    database.update_entry(conn, args.id, site, username, cipher, nonce)
    print("Updated!")

def cmd_delete(args):
    conn = open_db(args.db)
    get_key(conn)

    if input(f"Delete id={args.id}? [y/N] ").lower() != "y":
        print("Cancelled.")
        return

    if database.delete_entry(conn, args.id):
        print("Deleted.")
    else:
        print(f"No entry with id={args.id}")

def cmd_check(args):
    if args.password:
        run_breach_check(args.password)
    else:
        conn = open_db(args.db)
        key = get_key(conn)
        row = database.get_by_id(conn, args.id)
        if not row:
            print(f"No entry with id={args.id}")
            return
        pw = crypto_utils.decrypt(bytes(row["password"]), bytes(row["nonce"]), key)
        run_breach_check(pw)

def run_breach_check(password):
    print("  Checking HaveIBeenPwned...")
    try:
        count = hibp.check_breach(password)
    except Exception as e:
        print(f"  Check failed: {e}")
        return
    if count == 0:
        print("  All good — not found in any breach.")
    else:
        print(f"  WARNING: found {count:,} times in breaches. Change this password!")

# ── argument parser ───────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Simple Password Manager")
    parser.add_argument("--db", default=DB_PATH, help="Vault file path")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init")

    p = sub.add_parser("add")
    p.add_argument("--site")
    p.add_argument("--username")

    sub.add_parser("list")

    p = sub.add_parser("get")
    p.add_argument("--id", type=int, required=True)
    p.add_argument("--copy", action="store_true")

    p = sub.add_parser("search")
    p.add_argument("--site", required=True)

    p = sub.add_parser("update")
    p.add_argument("--id", type=int, required=True)

    p = sub.add_parser("delete")
    p.add_argument("--id", type=int, required=True)

    p = sub.add_parser("check")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--id", type=int)
    g.add_argument("--password")

    args = parser.parse_args()

    commands = {
        "init": cmd_init,
        "add": cmd_add,
        "list": cmd_list,
        "get": cmd_get,
        "search": cmd_search,
        "update": cmd_update,
        "delete": cmd_delete,
        "check": cmd_check,
    }
    commands[args.command](args)

if __name__ == "__main__":
    main()
