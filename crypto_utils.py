import os
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def generate_salt():
    # make a random 16 byte salt
    return os.urandom(16)

def derive_key(master_password, salt):
    # turn the master password into a 32 byte encryption key using argon2
    return hash_secret_raw(
        secret=master_password.encode(),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Type.ID
    )

def encrypt(plaintext, key):
    # encrypt a string and return the ciphertext + nonce
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return ciphertext, nonce

def decrypt(ciphertext, nonce, key):
    # decrypt and return the original string
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None).decode()
