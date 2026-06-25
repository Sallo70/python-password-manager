#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║        Python Password Manager v1.0.0                       ║
║        Author: Muhammad Suleman                             ║
║        Secure CLI Password Manager with Encryption          ║
╚══════════════════════════════════════════════════════════════╝
"""

import argparse
import base64
import hashlib
import json
import os
import sys
if sys.stdout.encoding != 'utf-8':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except AttributeError:
        pass

import string
import secrets
import getpass
import logging
from pathlib import Path
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s │ %(levelname)-8s │ %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

BANNER = r"""
    ╔═══════════════════════════════════════════════════╗
    ║     🔐 Python Password Manager v1.0.0            ║
    ║     by Muhammad Suleman                          ║
    ╚═══════════════════════════════════════════════════╝
"""

VAULT_FILE = Path("vault.enc")
MASTER_HASH_FILE = Path(".master_hash")


# ─── Encryption (XOR-based with key derivation) ─────────────

def derive_key(password: str, salt: bytes = None) -> tuple:
    """Derive an encryption key from the master password."""
    if salt is None:
        salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100000)
    return key, salt


def encrypt_data(data: str, key: bytes) -> bytes:
    """Encrypt data using XOR with derived key."""
    data_bytes = data.encode("utf-8")
    key_extended = (key * (len(data_bytes) // len(key) + 1))[:len(data_bytes)]
    encrypted = bytes(a ^ b for a, b in zip(data_bytes, key_extended))
    return base64.b64encode(encrypted)


def decrypt_data(encrypted: bytes, key: bytes) -> str:
    """Decrypt XOR-encrypted data."""
    data_bytes = base64.b64decode(encrypted)
    key_extended = (key * (len(data_bytes) // len(key) + 1))[:len(data_bytes)]
    decrypted = bytes(a ^ b for a, b in zip(data_bytes, key_extended))
    return decrypted.decode("utf-8")


# ─── Password Strength Checker ──────────────────────────────

def check_strength(password: str) -> dict:
    """Analyze password strength."""
    score = 0
    feedback = []

    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters")

    if len(password) >= 12:
        score += 1
    if len(password) >= 16:
        score += 1

    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("Add uppercase letters")

    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("Add lowercase letters")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("Add numbers")

    if any(c in string.punctuation for c in password):
        score += 1
    else:
        feedback.append("Add special characters (!@#$%^&*)")

    if len(set(password)) > len(password) * 0.6:
        score += 1
    else:
        feedback.append("Use more diverse characters")

    levels = {
        (0, 3): ("🔴 Weak", "weak"),
        (3, 5): ("🟡 Fair", "fair"),
        (5, 7): ("🟢 Strong", "strong"),
        (7, 9): ("🟢 Very Strong", "very_strong"),
    }

    level_label, level_key = "🔴 Weak", "weak"
    for (lo, hi), (label, key) in levels.items():
        if lo <= score < hi:
            level_label, level_key = label, key
            break

    bar_len = min(score * 3, 24)
    bar = "█" * bar_len + "░" * (24 - bar_len)

    return {
        "score": score,
        "max_score": 8,
        "level": level_key,
        "label": level_label,
        "bar": bar,
        "feedback": feedback,
    }


# ─── Password Generator ─────────────────────────────────────

def generate_password(length: int = 16, uppercase: bool = True,
                      lowercase: bool = True, digits: bool = True,
                      special: bool = True, exclude: str = "") -> str:
    """Generate a secure random password."""
    chars = ""
    if uppercase:
        chars += string.ascii_uppercase
    if lowercase:
        chars += string.ascii_lowercase
    if digits:
        chars += string.digits
    if special:
        chars += "!@#$%^&*()-_=+[]{}|;:,.<>?"

    chars = "".join(c for c in chars if c not in exclude)

    if not chars:
        raise ValueError("No characters available for password generation")

    # Ensure at least one char from each category
    password = []
    if uppercase:
        password.append(secrets.choice(string.ascii_uppercase))
    if lowercase:
        password.append(secrets.choice(string.ascii_lowercase))
    if digits:
        password.append(secrets.choice(string.digits))
    if special:
        password.append(secrets.choice("!@#$%^&*()-_=+"))

    remaining = length - len(password)
    password.extend(secrets.choice(chars) for _ in range(remaining))
    password_list = list(password)
    secrets.SystemRandom().shuffle(password_list)
    return "".join(password_list)


# ─── Vault Operations ───────────────────────────────────────

class Vault:
    """Encrypted password vault."""

    def __init__(self, master_password: str):
        self.key, self.salt = derive_key(master_password)
        self.entries = {}
        self._load()

    def _load(self):
        """Load and decrypt vault."""
        if VAULT_FILE.exists():
            try:
                raw = VAULT_FILE.read_bytes()
                self.salt = raw[:16]
                self.key, _ = derive_key.__wrapped__(self.key.hex(), self.salt) if hasattr(derive_key, '__wrapped__') else (self.key, self.salt)
                encrypted = raw[16:]
                decrypted = decrypt_data(encrypted, self.key)
                self.entries = json.loads(decrypted)
            except Exception:
                # Try with current key
                try:
                    raw = VAULT_FILE.read_bytes()
                    self.salt = raw[:16]
                    encrypted = raw[16:]
                    decrypted = decrypt_data(encrypted, self.key)
                    self.entries = json.loads(decrypted)
                except Exception:
                    self.entries = {}

    def _save(self):
        """Encrypt and save vault."""
        data = json.dumps(self.entries, indent=2)
        encrypted = encrypt_data(data, self.key)
        VAULT_FILE.write_bytes(self.salt + encrypted)

    def add(self, service: str, username: str, password: str, url: str = "", notes: str = "") -> dict:
        """Add a new password entry."""
        entry = {
            "username": username,
            "password": password,
            "url": url,
            "notes": notes,
            "created": datetime.now().isoformat(),
            "modified": datetime.now().isoformat(),
        }
        self.entries[service.lower()] = entry
        self._save()
        return entry

    def get(self, service: str) -> dict:
        """Retrieve a password entry."""
        return self.entries.get(service.lower())

    def delete(self, service: str) -> bool:
        """Delete a password entry."""
        if service.lower() in self.entries:
            del self.entries[service.lower()]
            self._save()
            return True
        return False

    def list_all(self) -> list:
        """List all stored services."""
        return [
            {
                "service": name,
                "username": entry["username"],
                "url": entry.get("url", ""),
                "created": entry.get("created", ""),
            }
            for name, entry in self.entries.items()
        ]

    def search(self, query: str) -> list:
        """Search entries by service name."""
        results = []
        for name, entry in self.entries.items():
            if query.lower() in name.lower():
                results.append({"service": name, **entry})
        return results


# ─── CLI Commands ────────────────────────────────────────────

def get_master_password():
    """Prompt for master password."""
    return getpass.getpass("   🔑 Master Password: ")


def cmd_init(args):
    """Initialize the vault with a master password."""
    print("\n   🔐 Initialize Password Vault")
    password = getpass.getpass("   Set Master Password: ")
    confirm = getpass.getpass("   Confirm Password: ")

    if password != confirm:
        print("   ❌ Passwords don't match!")
        return

    strength = check_strength(password)
    print(f"\n   Strength: {strength['label']}  [{strength['bar']}]")

    if strength["level"] == "weak":
        print("   ⚠️  Consider using a stronger master password!")

    key, salt = derive_key(password)
    master_hash = hashlib.sha256(password.encode()).hexdigest()
    MASTER_HASH_FILE.write_text(master_hash)

    # Create empty vault
    data = json.dumps({})
    encrypted = encrypt_data(data, key)
    VAULT_FILE.write_bytes(salt + encrypted)

    print("\n   ✅ Vault initialized successfully!")
    print(f"   📁 Vault file: {VAULT_FILE}")


def cmd_add(args):
    """Add a new entry."""
    master = get_master_password()
    vault = Vault(master)

    password = args.password
    if not password:
        if args.generate:
            password = generate_password(args.length)
            print(f"\n   🎲 Generated: {password}")
        else:
            password = getpass.getpass("   Password: ")

    entry = vault.add(args.service, args.username, password, args.url or "", args.notes or "")
    print(f"\n   ✅ Added '{args.service}' for {args.username}")


def cmd_get(args):
    """Retrieve an entry."""
    master = get_master_password()
    vault = Vault(master)

    entry = vault.get(args.service)
    if entry:
        print(f"\n   {'═' * 40}")
        print(f"   🏷️  Service:  {args.service}")
        print(f"   👤 Username: {entry['username']}")
        print(f"   🔑 Password: {entry['password']}")
        if entry.get("url"):
            print(f"   🌐 URL:      {entry['url']}")
        if entry.get("notes"):
            print(f"   📝 Notes:    {entry['notes']}")
        print(f"   📅 Created:  {entry.get('created', 'N/A')}")
        print(f"   {'═' * 40}")
    else:
        print(f"\n   ❌ No entry found for '{args.service}'")


def cmd_list(args):
    """List all entries."""
    master = get_master_password()
    vault = Vault(master)

    entries = vault.list_all()
    if entries:
        print(f"\n   📋 Stored Passwords ({len(entries)} entries):\n")
        for i, e in enumerate(entries, 1):
            print(f"   {i}. 🏷️  {e['service']:<20} 👤 {e['username']}")
    else:
        print("\n   📭 Vault is empty. Add passwords with 'add' command.")


def cmd_delete(args):
    """Delete an entry."""
    master = get_master_password()
    vault = Vault(master)

    if vault.delete(args.service):
        print(f"\n   ✅ Deleted '{args.service}'")
    else:
        print(f"\n   ❌ Entry '{args.service}' not found")


def cmd_generate(args):
    """Generate a password."""
    password = generate_password(
        length=args.length,
        uppercase=not args.no_upper,
        lowercase=not args.no_lower,
        digits=not args.no_digits,
        special=not args.no_special,
    )
    strength = check_strength(password)

    print(f"\n   🎲 Generated Password: {password}")
    print(f"   📏 Length: {len(password)}")
    print(f"   💪 Strength: {strength['label']}  [{strength['bar']}]")

    if args.count and args.count > 1:
        print(f"\n   More options:")
        for i in range(args.count - 1):
            p = generate_password(length=args.length)
            s = check_strength(p)
            print(f"   {i + 2}. {p}  {s['label']}")


def cmd_check(args):
    """Check password strength."""
    if args.password:
        password = args.password
    else:
        password = getpass.getpass("   Enter password to check: ")

    strength = check_strength(password)

    print(f"\n   💪 Strength Analysis:")
    print(f"   Score: {strength['score']}/{strength['max_score']}")
    print(f"   Level: {strength['label']}")
    print(f"   [{strength['bar']}]")

    if strength["feedback"]:
        print(f"\n   💡 Suggestions:")
        for tip in strength["feedback"]:
            print(f"      • {tip}")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(description="🔐 Secure CLI Password Manager")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Init
    subparsers.add_parser("init", help="🔐 Initialize vault")

    # Add
    ap = subparsers.add_parser("add", help="➕ Add a password")
    ap.add_argument("service", help="Service name (e.g., github)")
    ap.add_argument("username", help="Username/email")
    ap.add_argument("--password", "-p", help="Password (prompted if not given)")
    ap.add_argument("--generate", "-g", action="store_true", help="Auto-generate password")
    ap.add_argument("--length", "-l", type=int, default=16, help="Generated password length")
    ap.add_argument("--url", help="Service URL")
    ap.add_argument("--notes", help="Additional notes")

    # Get
    gp = subparsers.add_parser("get", help="🔍 Retrieve a password")
    gp.add_argument("service", help="Service name")

    # List
    subparsers.add_parser("list", help="📋 List all entries")

    # Delete
    dp = subparsers.add_parser("delete", help="🗑️ Delete an entry")
    dp.add_argument("service", help="Service name to delete")

    # Generate
    genp = subparsers.add_parser("generate", help="🎲 Generate a password")
    genp.add_argument("--length", "-l", type=int, default=16, help="Password length")
    genp.add_argument("--count", "-c", type=int, default=1, help="Number of passwords")
    genp.add_argument("--no-upper", action="store_true", help="Exclude uppercase")
    genp.add_argument("--no-lower", action="store_true", help="Exclude lowercase")
    genp.add_argument("--no-digits", action="store_true", help="Exclude digits")
    genp.add_argument("--no-special", action="store_true", help="Exclude special chars")

    # Check
    cp = subparsers.add_parser("check", help="💪 Check password strength")
    cp.add_argument("password", nargs="?", help="Password to check")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    commands = {
        "init": cmd_init, "add": cmd_add, "get": cmd_get,
        "list": cmd_list, "delete": cmd_delete, "generate": cmd_generate,
        "check": cmd_check,
    }

    try:
        commands[args.command](args)
    except KeyboardInterrupt:
        print("\n\n   ⚠️  Cancelled.")
    except Exception as e:
        print(f"\n   ❌ Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
