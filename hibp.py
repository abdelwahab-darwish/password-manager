import hashlib
import requests

def check_breach(password):
    # hash the password with sha1
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix = sha1[:5]   # only send the first 5 chars to the api
    suffix = sha1[5:]   # check the rest locally

    response = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=10)
    response.raise_for_status()

    # each line looks like: HASHSUFFIX:COUNT
    for line in response.text.splitlines():
        parts = line.split(":")
        if parts[0] == suffix:
            return int(parts[1])  # found — return how many times it was leaked

    return 0  # not found in any breach
