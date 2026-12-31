#student name: mahmmuod najjar
#student id: 251086

def read_file(filename):
    with open(filename, "r") as f:
        text = f.read()
    lines = []
    line = ""

    for char in text:
        if char == "\n":
            lines.append(line)
            line = ""
        else:
            line = line + char

    if line != "":
        lines.append(line)
    return lines

def get_fields(line):
    count = 0
    first = 0
    second = 0
    i = 0

    while i < len(line):
        if line[i] == ",":
            count = count + 1
            if count == 1:
                first = i
            elif count == 2:
                second = i
        i = i + 1

    if count != 2:
        return []

    username = line[0:first].strip()
    ip = line[first + 1:second].strip()
    status = line[second + 1:].strip()

    return [username, ip, status]

def is_valid(fields):
    if len(fields) == 0:
        return False

    if fields[0] == "" or fields[1] == "" or fields[2] == "":
        return False

    if fields[2] == "SUCCESS" or fields[2] == "FAILED":
        return True

    return False

def analyze(lines):
    total = 0
    valid = 0
    success = 0
    failed = 0
    users = {}
    ips = {}
    invalid = []

    for line in lines:
        if line.strip() == "":
            continue

        total = total + 1
        fields = get_fields(line)

        if is_valid(fields):
            valid = valid + 1
            username = fields[0]
            ip = fields[1]
            status = fields[2]

            if status == "SUCCESS":
                success = success + 1
            else:
                failed = failed + 1

                if username in users:
                    users[username] = users[username] + 1
                else:
                    users[username] = 1

                if ip in ips:
                    ips[ip] = ips[ip] + 1
                else:
                    ips[ip] = 1
        else:
            invalid.append(line)
    data = {
        "total": total,
        "valid": valid,
        "success": success,
        "failed": failed,
        "users": users,
        "ips": ips,
        "invalid": invalid
    }
    return data
def find_suspicious(data, threshold):
    bad_users = []
    bad_ips = []

    for user in data["users"]:
        if data["users"][user] >= threshold:
            bad_users.append(user)

    for ip in data["ips"]:
        if data["ips"][ip] >= threshold:
            bad_ips.append(ip)

    return bad_users, bad_ips

def get_percentage(data):
    if data["valid"] == 0:
        return 0

    return data["failed"] / data["valid"] * 100

def find_highest(users):
    highest = 0

    for user in users:
        if users[user] > highest:
            highest = users[user]

    return highest


def write_report(data, threshold):
    percent = get_percentage(data)
    highest = find_highest(data["users"])
    bad_users, bad_ips = find_suspicious(data, threshold)

    with open("security_report.txt", "w") as f:
        f.write("========== SECURITY LOG REPORT ==========\n")
        f.write("Total Records: " + str(data["total"]) + "\n")
        f.write("Valid Records: " + str(data["valid"]) + "\n")
        f.write("Invalid Records: " + str(len(data["invalid"])) + "\n")
        f.write("Successful Logins: " + str(data["success"]) + "\n")
        f.write("Failed Logins: " + str(data["failed"]) + "\n")

        value = int(percent * 100 + 0.5)
        decimals = str(value % 100)

        if len(decimals) == 1:
            decimals = "0" + decimals

        f.write("Failure Percentage: " + str(value // 100) + "." + decimals + "%\n")
        f.write("FAILED ATTEMPTS BY USER\n")

        if len(data["users"]) == 0:
            f.write("None\n")

        for user in data["users"]:
            f.write(user + ": " + str(data["users"][user]) + "\n")

        f.write("FAILED ATTEMPTS BY IP ADDRESS\n")

        if len(data["ips"]) == 0:
            f.write("None\n")

        for ip in data["ips"]:
            f.write(ip + ": " + str(data["ips"][ip]) + "\n")

        f.write("SUSPICIOUS ACTIVITY\n")

        if len(bad_users) == 0:
            f.write("Suspicious User: None\n")

        for user in bad_users:
            f.write("Suspicious User: " + user + "\n")

        if len(bad_ips) == 0:
            f.write("Suspicious IP: None\n")

        for ip in bad_ips:
            f.write("Suspicious IP: " + ip + "\n")

        if highest == 0:
            f.write("Highest Failed Attempts: None\n")
        else:
            for user in data["users"]:
                if data["users"][user] == highest:
                    f.write("Highest Failed Attempts: " + user + " (" + str(highest) + ")\n")

        if len(bad_users) > 0 or len(bad_ips) > 0:
            f.write("Security Alert: Suspicious activity detected!\n")
        else:
            f.write("No suspicious activity detected.\n")

        f.write("=========================================\n")
        
def write_invalid(data):
    with open("invalid_events.txt", "w") as f:
        for line in data["invalid"]:
            f.write(line + "\n")
threshold = 3
data = {}

while True:
    print("===== SECURITY LOG ANALYZER =====")
    print("1. Analyze a log file")
    print("2. Display the security report")
    print("3. Display suspicious users")
    print("4. Change the failed login threshold")
    print("5. Exit")

    choice = input("Enter your choice: ").strip()

    if choice == "1":
        filename = input("Enter file name: ").strip()

        if filename == "":
            filename = "events.txt"

        data = {}
        try:
            lines = read_file(filename)
            result = analyze(lines)

            data = result
            write_report(result, threshold)
            write_invalid(result)

            if result["total"] == 0:
                print("The file is empty")
            else:
                print("Analysis done")

        except FileNotFoundError:
            print("File not found")

        except (OSError, UnicodeDecodeError):
            print("Error reading or writing the file")

    elif choice == "2":
        if len(data) == 0:
            print("Analyze a file first")
        else:
            try:
                with open("security_report.txt", "r") as f:
                    print(f.read())

            except OSError:
                print("Cannot open the report file")
    elif choice == "3":
        if len(data) == 0:
            print("Analyze a file first")
        else:
            bad_users, bad_ips = find_suspicious(data, threshold)

            for user in bad_users:
                print("Suspicious User:", user)

            for ip in bad_ips:
                print("Suspicious IP:", ip)

            if len(bad_users) == 0 and len(bad_ips) == 0:
                print("No suspicious activity")

    elif choice == "4":
        try:
            number = int(input("Enter new threshold: "))

            if number > 0:
                threshold = number
                print("Threshold changed")

                if len(data) > 0:
                    try:
                        write_report(data, threshold)

                    except OSError:
                        print("Cannot update the report file")

            else:
                print("The number must be more than 0")

        except ValueError:
            print("Enter an integer")

    elif choice == "5":
        print("Goodbye")
        break

    else:
        print("Invalid choice")