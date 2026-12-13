"""
Asset Risk Report
Reads a vulnerability-scan export (CSV), validates it, scores each asset,
and writes a plain-text risk report. Mirrors the IST 140 final-review
Part 1 program (inventory.py) with a security dataset.

Rules for this file:
- Do NOT use `with open()` in this project. Use open() + try/finally (exam pattern).
- Do NOT add imports.
- Replace every `raise NotImplementedError` with your code.
"""
import csv


# ---------------------------------------------------------------------------
# main(): retry loop. Keeps asking for file names until a report is written.
# Must catch FileNotFoundError, ValueError, and RuntimeError (as error).
# ---------------------------------------------------------------------------
def main():
    done = False
    while not done:
        try:
            input_name = input("Please enter input name: ")
            output_name = input("Please enter output name: ")
            names, vulns, cvss = read_file(input_name)
            total, top_name = calculate_risk(names, vulns, cvss)
            write_report(output_name, names, vulns, cvss, total, top_name)
            print("Success!"+ output_name)
            done = True

        except FileNotFoundError:
            print("File not found")

        except ValueError:
            print("Invalid value")

        except RuntimeError as e:
            print("Error:", e)



# ---------------------------------------------------------------------------
# read_file(): open the file, hand it to read_data(), ALWAYS close it.
# open() goes BEFORE the try (if open fails there is nothing to close).
# ---------------------------------------------------------------------------
def read_file(filename):
    infile = open(filename, "r")
    try:
        return read_data(infile)
    finally:
        infile.close()



# ---------------------------------------------------------------------------
# read_data(): parse an already-open file object.
# Returns three parallel lists: names (str), vulns (int), cvss (float).
#
# Raise exactly:
#   RuntimeError("File is empty.")              -> header line is empty
#   ValueError("Line format incorrect.")         -> line does not have 3 fields
#   ValueError("Negative values are not allowed.") -> vulns < 0 or cvss < 0
#   ValueError("CVSS must be between 0 and 10.")   -> cvss > 10
#   RuntimeError("No valid scan data.")          -> zero data lines after header
# Non-numeric vulns/cvss: let int()/float() raise ValueError on their own.
# Skip lines that are blank or start with "#".
# ---------------------------------------------------------------------------
def read_data(infile):
    header = infile.readline().strip()
    if header == "":
       raise RuntimeError("File is empty")
    names = []
    vulns = []
    cvss = []
    for line in infile:
        line = line.strip()
        if line == "" or line.startswith("#"):
            continue

        parts  = line.split(",")
        if len(parts) !=3:
            raise ValueError("Incorrect Line format")

        name = parts[0]
        vuln = parts[1]
        score = parts[2]

        name = name.strip()
        vuln = int(vuln.strip())
        score = float(score.strip())
        if  vuln < 0 or score < 0:
            raise ValueError("Negative values are not allowed")
        if score > 10:
            raise ValueError("CVSS must be between 0 and 10.")
        vulns.append(vuln)
        cvss.append(score)
        names.append(name)
    if len(names) == 0:
        raise RuntimeError("No valid scan data ")

    return names, vulns, cvss



# ---------------------------------------------------------------------------
# calculate_risk(): accumulator + running max (the loop from the exam's main()).
# risk for one asset = vulns[i] * cvss[i]
# Returns (total_risk, highest_asset). Ties: the FIRST asset keeps the title.
# ---------------------------------------------------------------------------
def calculate_risk(names, vulns, cvss):
    total_risk = 0.0
    highest_risk = 0
    top_name = ""
    for i in range(len(names)):
        risk = vulns[i] * cvss[i]
        total_risk += risk
        if risk > highest_risk:
            highest_risk = risk
            top_name = names[i]
    return total_risk, top_name
# ---------------------------------------------------------------------------
# write_report(): write the report with open() + try/finally.
# Exact format (dashes line is 17 dashes):
#   Asset Risk Report
#   -----------------
#   web-01: 4 vuln(s) at 6.50 avg CVSS
#   ...one line per asset...
#   -----------------
#   Total risk score: 74.80
#   Highest-risk asset: db-01
# ---------------------------------------------------------------------------
def write_report(filename, names, vulns, cvss, total_risk, highest_risk):
    outfile = open(filename, "w")
    try:
        writer = outfile.write(" ASSET Risk Report\n")
        for i in range(len(names)):
            outfile.write(f"{names[i]},{vulns[i]},{cvss[i]:.2f}\n")
        writer = outfile.write(f' Total Risk: {total_risk:.2f}\n')
        writer = outfile.write(f' Highest Risk: {highest_risk}\n')
    finally:
        outfile.close()


# ---------------------------------------------------------------------------
# Entry point. (The exam file calls main() bare; the guard stops it running
# when the tests import this file.)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    main()
