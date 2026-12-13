import time
import pyperclip

def copy_and_clear(text, delay=30):
    pyperclip.copy(text)
    print(f"  Copied to clipboard. Clearing in {delay} seconds... ")

    try:
        time.sleep(delay)  # just wait on the main thread — no background thread needed
    except KeyboardInterrupt:
        print("\n  Skipped clipboard clear.")
        return

    if pyperclip.paste() == text:
        pyperclip.copy("")
        print("  Clipboard cleared.")
