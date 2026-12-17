"""Sixten

IDS, Intrusion detection program. The user inputs a folder, and the program finds every file in that folder,
and hashes it. The first run is saved as a baseline, later runs are compared against the baseline to check for new,
changed and deleted files. Lastly the program writes a report with the information it has gathered.
"""

import os
import hashlib

BASELINE_PATH = "lab4-ids/baseline.txt"
LOG_PATH = "lab4-ids/logfile.txt"

def check_file_exist():
    """Creates the folder, baseline and logifle if they are missing"""
    os.makedirs("lab4-ids", exist_ok=True)
    for file_path in [BASELINE_PATH, LOG_PATH]:
        if not os.path.exists(file_path):
            open(file_path, "w").close()

def hash_file(full_path, log_entries):
    """Hash one file with md5 and adds the result to log_entries"""
    with open(full_path, "rb") as file:
        file_contents = file.read()
    file_hash = hashlib.md5(file_contents).hexdigest()
    path_hash_pair = {full_path : file_hash}
    log_entries.append(f"{path_hash_pair} :\n")

def hash_files(path):
    """Hashes every file in a folder and returns the log"""
    logfile = []

    for full_path in find_files(path):
        hash_file(full_path, logfile)

    return logfile

def find_files(path):
    """Recursive function that finds all files in a folder, including subfolders"""
    files = []

    paths = os.listdir(path)

    for item in paths:
        full_path = os.path.join(path, item)

        if os.path.isfile(full_path):
            files.append(full_path)

        elif os.path.isdir(full_path):
            files.extend(find_files(full_path))
    return files

def create_baseline_if_empty(log_entries):
    """Saves the current log as a baseline if there isnt one"""
    if os.path.getsize(BASELINE_PATH) == 0:
        with open(BASELINE_PATH, "w") as baseline:
            baseline.writelines(log_entries)

def load_log(file_path):
    """Reads a log file and returns it as a dict in the correct format"""
    log = {}
    with open(file_path, "r") as file:
        for line in file:
            line = line.strip()
            line = line[:-2]
            line = line[1:-1]
            path, hash_value = line.split(": ")
            log[path.strip("'\"")] = hash_value.strip("'\"")
    return log

def compare_entries():
    """Compares the baseline to the current log and prints a report"""
    old_log = load_log(BASELINE_PATH)
    new_log = load_log(LOG_PATH)

    added_files = []
    deleted_files = []
    modified_files = []

    for path, new_hash in new_log.items():
        if path not in old_log:
            added_files.append(path)
        elif old_log[path] != new_hash:
            modified_files.append(path)
    
    for path in old_log:
        if path not in new_log:
            deleted_files.append(path)

    if added_files or deleted_files or modified_files:
        print("Report")
        print("------")
        print("WARNING!")
    if added_files:
        print("\nNEW FILES")
        print("---------")
        for file in added_files:
            print(file)
    if modified_files:
            print("\nCHANGED FILES")
            print("---------")
            for file in modified_files:
                print(file)
    if deleted_files:
        print("\nREMOVED FILES")
        print("---------")
        for file in deleted_files:
            print(file)
    
    if not (added_files or deleted_files or modified_files):
        print("No changes")

def main():
    """Runs the program"""
    check_file_exist()

    print("Welcome to Intrusion Detection Check")
    print("------------------------------------")
    print("What folder (path full or relative) do you want to protect?")

    path = os.path.abspath(input(""))

    while not os.path.isdir(path):
        if not os.path.exists(path):
            print("Error, please enter a valid folder")
        else:
            print("Error, you entered a file, please enter a folder")
        path = os.path.abspath(input(""))

    log_entries = hash_files(path)

    with open(LOG_PATH, "w") as logfile:
        logfile.writelines(log_entries)

    create_baseline_if_empty(log_entries)
    compare_entries()

   
if __name__ == "__main__":
    main()