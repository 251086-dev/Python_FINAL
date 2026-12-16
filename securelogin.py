# securelogin.py - SecureLogin course project
# Team: Dinglings from different Siblings
# Members: Mahmmoud Najjar  Ryad Alamayreh
from datetime import datetime

COMMON = ["password1", "Password1", "12345678", "Qwerty123", "Admin123"]


def is_strong(password):
    """Return True if password is 8+ chars, has a digit, an uppercase, and is not in COMMON."""
    if len(password) < 8:
        return False
    if password in COMMON:
        return False
    has_digit = False
    has_upper = False
    for ch in password:
        if ch.isdigit():
            has_digit = True
        if ch.isupper():
            has_upper = True
    return has_digit and has_upper


def save_user(name, password):
    """Append one account line (name,password) to users.txt."""
    with open("users.txt", "a") as file:
        file.write(f"{name},{password}\n")


def load_users():
    """Read users.txt and return a dictionary {name: password}, or {} if missing."""
    users = {}
    try:
        with open("users.txt") as file:
            for line in file:
                clean_line = line.strip()
                if clean_line != "":
                    parts = clean_line.split(",")
                    users[parts[0]] = parts[1]
    except FileNotFoundError:
        return {}
    return users


