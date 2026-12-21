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

    
def count_failed(lines):
    """Count FAILED lines per IP and return a dictionary {ip: count}."""
    counts = {}
    for line in lines:
        if "FAILED" in line:
            ip = get_field(line, "ip")
            if ip in counts:
                counts[ip] += 1
            else:
                counts[ip] = 1
    return counts

def find_attacker(counts):
    """Return the IP with the highest number of failed attempts."""
    top_ip = ""
    most = -1
    for ip in counts:
        if counts[ip] > most:
            most = counts[ip]
            top_ip = ip
    return top_ip

def targeted_users(lines, ip):
    """Return a sorted list of unique usernames that ip failed to log in to."""
    users = set()
    for line in lines:
        if "FAILED" in line and get_field(line, "ip") == ip:
            user = get_field(line, "user")
            if user:
                users.add(user)
    return sorted(users)



def find_breach(lines, ip):
    """Return the first SUCCESS log line from ip, or " " if none"""
    
    for line in lines:
        if "SUCCESS" in line and get_field(line, "ip") == ip:
            return line
    
    return ""



def investigate():
    """Read a log file, save the report to report.txt, and print it."""
    
    filename = input("Log file name: ")
    lines = read_log(filename)
    equale = "=========================================="
    tab = "        "
    if lines == []:
        return

    counts = count_failed(lines)
    total = 0

    for ip in counts:
        total = total + counts[ip]

    attacker = find_attacker(counts)
    names = targeted_users(lines, attacker)
    names_text = ", ".join(names)
    breach = find_breach(lines, attacker)

    with open("report.txt", "w") as out:
        out.write(f"{equale}\n")
        out.write(f"{tab}CASE REPORT  -  SecureLogin\n")
        out.write(f"{equale}\n")
        out.write(f"Evidence file: {tab} {filename}\n")
        out.write(f"Lines in the log: {tab} {len(lines)}\n")
        out.write(f"Failed attempts:  {tab} {total}\n")
        out.write("\n")
        out.write("Failed attempts by ip:\n")
    
        for ip in counts:
            out.write(f"   {ip} {tab} {counts[ip]}\n")
        out.write("\n")
        out.write(f"Attacker ip: {tab} {attacker}\n")
        out.write(f"Accounts targeted:  {names_text}\n")
    
        if breach != "":
            user = get_field(breach, "user")
            out.write(f"BREACH: {tab} {breach}\n")
            out.write("\n")
            out.write(f"VERDICT: The attacker broke into the account {user}.\n")
            out.write(f"ACTION:  Block {attacker} and change the password of {user}.\n")
        else:
            out.write(f"BREACH: {tab} none\n")
            out.write("\n")
            out.write("VERDICT: The attack failed. No account was broken.\n")
            out.write(f"ACTION:  Block {attacker}.\n")
        out.write(f"{equale}\n")

    with open("report.txt", "r") as file:
        print(file.read().rstrip())

    print("Report saved to report.txt")


def main():
    """Main program loop for SecureLogin."""
    users = load_users()
    locked = set()

    while True:
        print("1. Create account")
        print("2. Login")
        print("3. Investigate log")
        print("4. Quit")
        choice = input("Choice: ")

        if choice == "1":
            create_account(users)
        elif choice == "2":
            login(users, locked)
        elif choice == "3":
            investigate()
        elif choice == "4":
            break
        else:
            print("Invalid choice.")

main()