# 🔐 Python Password Manager

<div align="center">

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Security](https://img.shields.io/badge/Security-Encrypted-red?style=for-the-badge&logo=shield)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

**Secure CLI Password Manager with Encryption & Password Generator**

</div>

---

## ✨ Features

- 🔐 **Encrypted Vault** — PBKDF2 key derivation + XOR encryption
- 🎲 **Password Generator** — Cryptographically secure random passwords
- 💪 **Strength Checker** — Real-time password strength analysis with visual bar
- ➕ **CRUD Operations** — Add, retrieve, list, search, delete entries
- 🔑 **Master Password** — Single master key to unlock all passwords
- 📦 **Zero Dependencies** — Uses Python stdlib only

## 🚀 Quick Start

```bash
git clone https://github.com/muhammad-suleman/python-password-manager.git
cd python-password-manager

# Initialize vault
python main.py init

# Add a password
python main.py add github user@email.com --generate

# Retrieve
python main.py get github

# List all
python main.py list
```

## 📖 Usage

```bash
# Generate strong password
python main.py generate --length 20 --count 5

# Check password strength
python main.py check "MyP@ssw0rd!"

# Add with auto-generated password
python main.py add twitter user123 -g -l 20 --url https://twitter.com

# Delete entry
python main.py delete twitter
```

## 🔒 Security

- PBKDF2-HMAC-SHA256 key derivation (100,000 iterations)
- Random salt per vault initialization
- Encrypted at rest — vault file is unreadable without master password
- No passwords transmitted over network

## 👤 Author

**Muhammad Suleman** — [salimananp@gmail.com](mailto:salimananp@gmail.com)

## 📄 License

MIT License
