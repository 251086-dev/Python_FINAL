# securelogin.py - SecureLogin course project
# Team: Dinglings from different Siblings
# Members1 : Mahmmoud Najjar 251086-dev || function 1 2 3 4 5 9 10  + main function and other functions
# Members2 : Ryad Alamayreh Ryad-alamayher || function 6 7 8 11 12 13
from datetime import datetime

COMMON = ["password1", "Password1", "12345678", "Qwerty123", "Admin123"]

#1
def is_strong(password):
    """Return True if password is 8+ chars, has a digit, has an uppercase letter, and is not in COMMON."""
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

#2
def save_user(name, password):
    """Append one account line that has name and password to users.txt."""
    with open("users.txt", "a") as file:
        file.write(f"{name},{password}\n") 

#3
def rewrite_users(users):
    """Overwrite users.txt with all current {name: password} accounts."""
    with open("users.txt", "w") as file:
        for name, password in users.items():
            file.write(f"{name},{password}\n")

#4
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

#5
def write_log(status, name):
    """Add one line to the end of auth.log: current time, status, and username."""
    time = datetime.now().strftime("%H:%M:%S")
    with open("auth.log", "a") as file:
        file.write(f"{time} {status} user={name}\n")

#6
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
    if len(name) < 4:
        print("Username must be at least 4 characters long.")
        return False
    for ch in name:
        if not (ch.isalnum() or ch == "_"):
            print("Username can only contain letters, digits, and underscores.")
            return False
    return True
    
    users[name] = password
    save_user(name, password) 
    write_log("CREATED", name)
    print(f"Account {name} created.")

#7
def login(users, locked):
    """Allow up to 3 login attempts and lock the account after 3 failures."""
    name = input("Username: ")

    if name in locked:
        print("This account is locked.")
        return

    for _ in range(3):
        print("enter -9999 to exit")
        password = input("Password: ")
        if name in users and users[name] == password:
            print(f"Welcome, {name}!")
            write_log("SUCCESS", name)
            return
        elif password == "-9999":
            return
        else:
            print("Wrong password.")
            write_log("FAILED", name)

    locked.add(name)
    print("Account locked.")
    write_log("LOCKED", name)

#8
def get_field(line, name):
    """Return the value after name=, or '' if not found."""
    prefix = name + "="
    for part in line.split():
        if part.startswith(prefix):
            return part[len(prefix):]
    return ""

#9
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

#10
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

#11
def find_attacker(counts):
    """Return the IP with the highest number of failed attempts."""
    top_ip = ""
    most = -1
    for ip in counts:
        if counts[ip] > most:
            most = counts[ip]
            top_ip = ip
    return top_ip

#12
def targeted_users(lines, ip):
    """Return a sorted list of unique usernames that ip failed to log in to."""
    users = set()
    for line in lines:
        if "FAILED" in line and get_field(line, "ip") == ip:
            user = get_field(line, "user")
            if user:
                users.add(user)
    return sorted(users)

#13
def find_breach(lines, ip):
    """Return the first SUCCESS log line from ip, or '' if none."""
    for line in lines:
        if "SUCCESS" in line and get_field(line, "ip") == ip:
            return line
    return ""

#14
def investigate():
    """Read a log file, save the report to report.txt, and print it."""
    filename = input("Log file name: ")
    lines = read_log(filename)
    if not lines:
        return

    equal = "=" * 35
    tab = "        "

    counts = count_failed(lines)
    total = sum(counts.values())

    attacker = find_attacker(counts)
    names = targeted_users(lines, attacker) if attacker else []
    names_text = ", ".join(names)
    breach = find_breach(lines, attacker) if attacker else ""

    with open("report.txt", "w") as out:
        out.write(f"{equal}\n")
        out.write(f"{tab}CASE REPORT  -  SecureLogin\n")
        out.write(f"{equal}\n")
        out.write(f"Evidence file: {tab} {filename}\n")
        out.write(f"Lines in the log: {tab} {len(lines)}\n")
        out.write(f"Failed attempts:  {tab} {total}\n")
        out.write("\n")
        out.write("Failed attempts by ip:\n")

        for ip, count in counts.items():
            out.write(f"   {ip} {tab} {count}\n")
        out.write("\n")
        out.write(f"Attacker ip: {tab} {attacker if attacker else 'none'}\n")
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
            if attacker:
                out.write(f"ACTION:  Block {attacker}.\n")
            else:
                out.write("ACTION:  No attacker IP to block.\n")
        out.write(f"{equal}\n")

    with open("report.txt", "r") as file:
        print(file.read().rstrip())

    print("Report saved to report.txt")

#15
def check_username(name):
    """Return True if name is 3+ chars and only letters, digits, or underscores."""
    print("enter -9999 to exit")
    if name == "-9999":
        return False
    if len(name) < 3:
        return False
    for ch in name:
        if not (ch.isalnum() or ch == "_"):
            return False
    return True

#16
def check_username_exists(name, users=None):
    """Return True if name exists in users (or reloads from users.txt if None)."""
    if users is None:
        users = load_users()
    return name in users

#17
def change_password(users):
    """Ask for a username and new password, validate, and update the account."""
    print("Enter old password to confirm:")
    old_password = input()
    name = input("Username: ")
    if name == "-9999":
            return
    if old_password == "-9999":
                return
    if users[name] != old_password:
                print("Incorrect old password.")
                return
    print("enter -9999 to exit")
    
    if not check_username_exists(name, users):
        print("This username does not exist.")
        return
        
    password = input("New password: ")
    if password == "-9999":
        return
    if not is_strong(password):
        print("Weak password. Use 8+ characters, a digit and an uppercase letter.")
        return
    
    users[name] = password
    rewrite_users(users)
    write_log("CHANGED", name)
    print(f"Password for {name} changed.")

#18
def rules():
    """Print the rules for usernames and passwords."""
    star = "*" * 45
    print("\n" + star)
    print("\nUsername rules:")
    print("  - At least 3 characters")
    print("  - Only letters, digits, or underscores")
    print("")
    print("Password rules:")
    print("  - At least 8 characters")
    print("  - At least one digit")
    print("  - At least one uppercase letter")
    print("  - Not a common password (e.g., password1, Password1, 12345678, Qwerty123, Admin123)")
    print("\n" + star + "\n")


def main():
    """Main program loop for SecureLogin."""
    users = load_users()
    locked = set()
    equal = "=" * 35
    star = "*" * 20
    tab = "        "
    title = "SecureLogin Menu:"
    goodbye = "bye!"

    while True:
        print()
        print(equal)
        print(tab + title)
        print(equal)
        print()
        print("1. Rules")
        print("2. Create account")
        print("3. Login")
        print("4. Check username existence")
        print("5. Change password")
        print("6. Investigate a log file")
        print("7. Quit\n")

        choice = input("Choice: ")

        if choice == "1":
            rules()
        elif choice == "2":
            create_account(users)
        elif choice == "3":
            login(users, locked)
        elif choice == "4":
            name = input("Username: ")
            if check_username_exists(name, load_users()):
                print("Username exists.\n")
            else:
                print("Username does not exist.\n")
        elif choice == "5":
            change_password(users)
        elif choice == "6":
            investigate()
        elif choice == "7":
            print("\n" + star + "\n")
            print(tab + goodbye + "\n")
            print(star)
            print()
            break
        else:
            print("Invalid choice.")


main()