import sys #import libaries
import os

##Network Log Analyzer

##This script reads a network log file provided via command line, counts total requests and failed login attempts per IP address, prints suspicious activity to the console, and saves a report in the 'reports' folder.

# Step 1: Get log file from command line
if len(sys.argv) != 2: #if cmnd line args are not equal 2
    print("Usage: python3 analyzer.py <log_file>") #print msg
    sys.exit(1)#shut down program

log_file = sys.argv[1]# varible stored as log_file as the second varible in cmnd line args

# Step 2: Initialize dictionaries
ip_count = {}
failed_logins = {}

# Step 3: Read and analyze log
try:
    with open(log_file, "r") as file: #open file and read
        for line in file: #loop through each line in file
            parts = line.strip().split()# .strip get rid of leading/trailing white space, and .split splits line by space [ip, action]
            if len(parts) != 2: # if parts [ip, action] continue
                continue  # skip bad lines

            ip, action = parts #unpack parts variable into 2 variables

            # Count total requests per IP
            ip_count[ip] = ip_count.get(ip, 0) + 1 #everytime the loop iterates the and the ip is the same we add 1

            # Track failed logins
            if action.upper() == "FAIL": #if action = fail
                failed_logins[ip] = failed_logins.get(ip, 0) + 1 #add one to failed_logins

except FileNotFoundError: # if we get this error then print the error msg// also means that the file is not in folder
    print(f"Error: File '{log_file}' not found!")
    sys.exit(1)

# Step 4: Print report
print("\n--- Network Security Report ---\n") #print header

for ip, count in failed_logins.items():  # loop through ip and count together through failed_logins
    if count > 3:# if failed logins count is less than 3
        print(f"Suspicious IP: {ip} ({count} failed logins)") #print msg

for ip, count in ip_count.items():# loop through ip and count items
    if count > 5:# if ip adress comes up more than 5 times
        print(f"High traffic from {ip}: {count} requests")#print msg

# Step 5: Save report in 'reports' folder
os.makedirs("reports", exist_ok=True)# creates file and names it if it exits already then it won't crash
report_path = os.path.join("reports", "report.txt") # creates file path

with open(report_path, "w") as report: # opens file and uses write function
    report.write("--- Network Security Report ---\n\n")#writes header
    for ip, count in failed_logins.items():#loop through ip and count items
        if count > 3: #if count is greater than 3
            report.write(f"Suspicious IP: {ip} ({count} failed logins)\n") #write msg
    for ip, count in ip_count.items():#loop through ip and count items from dictionary items
        if count > 5: #if count is more than 5
            report.write(f"High traffic from {ip}: {count} requests\n")# write msg

print(f"\nReport saved to '{report_path}'")#print msg
