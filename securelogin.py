# securelogin.py - SecureLogin course project
# Team: Dinglings from different Siblings
# Members: Mahmmoud Najjar  Ryad Alamayreh
from datetime import datetime
from unicodedata import name

COMMON = ["password1", "Password1", "12345678", "Qwerty123", "Admin123"]


def is_strong(password):
    """Return True if password is 8+ chars, has a digit, has an uppercase letter , and is not in COMMON."""
    if len(password) < 8:
        return False
    if password in COMMON:
        return False
    
    isa_digit = False
    isan_upper = False
    for ch in password:
        if ch.isdigit():
            isa_digit = True
        if ch.isupper():
            isan_upper = True
    return isa_digit and isan_upper


def save_user(name, password):
    """Append one account line that has name and password to users.txt."""
    with open("users.txt", "a") as file:
        file.write(f"{name},{password}\n")


def load_users():
    """Read users.txt and return a dictionary {name: password}, or {} if missing."""
    users = {}
    try:
        with open("users.txt", "r") as file:
            for line in file:
                clean_line = line.strip()
                if clean_line != "":
                    parts = clean_line.split(",")
                    users[parts[0]] = parts[1]
    except FileNotFoundError:
        return {}
    return users


def write_log(status, name):
    """Adds one line to the end of the file auth.log: current time, status, and username."""
    time = datetime.now().strftime("%H:%M:%S")
    with open("auth.log", "a") as file:
        file.write(f"{time} {status} user={name}\n")


def create_account(users):
    """Ask for a new username and password, validate, and save the account."""
    name = input("New username: ")
    if name in users:
        print("This username is taken.")
        return
    
    password = input("New password: ")
    if not is_strong(password):
        print("Weak password. Use 8+ characters, a digit and an uppercase letter.")
        return
    
    users[name] = password
    save_user(name, password)
    write_log("CREATED", name)
    print(f"Account {name} created.")


def login(users, locked):
    """Allow up to 3 login attempts and lock the account after 3 failures."""
    name = input("Username: ")


    if name in locked:
        print("This account is locked.")
        return



    for i in range(3):

        password = input("Password: ")
        if name in users and users[name] == password:
            print(f"Welcome, {name}!")
            write_log("SUCCESS", name)
            return
        else:
            print("Wrong password.")
            write_log("FAILED", name)


    locked.add(name)
    print("Account locked.")
    write_log("LOCKED", name)



def get_field(line, name):
    """Return the value after name=, or " " """

    prefix = name + "="

    for part in line.split():
        if part.startswith(prefix):
            return part[len(prefix):]
        
    return ""



def read_log(filename):
    """Read a log file and return a list of non-empty lines, or [] if missing."""
    lines = []
  
    try:
        with open(filename, "r") as file:
            for line in file:
                clean_line = line.strip()
                if clean_line != "":
                    lines.append(clean_line)
    except FileNotFoundError:
        print("File not found.")
        return []
    
    return lines