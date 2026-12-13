"""
Asset Risk Report
Reads a vulnerability-scan export (CSV), validates it, scores each asset
(open vulns x average CVSS), and writes a plain-text risk report.
"""


# ---------------------------------------------------------------------------
# main(): ask for file names, run the pipeline, and retry on any error
# until a report is written.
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
# read_file(): open the file, hand it to read_data(), and always close it.
# ---------------------------------------------------------------------------
def read_file(filename):
    infile = open(filename, "r")
    try:
        return read_data(infile)
    finally:
        infile.close()


# ---------------------------------------------------------------------------
# read_data(): parse rows into 3 parallel lists (names, vuln counts, CVSS).
# ValueError for a bad row; RuntimeError for an empty or data-less file.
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
# calculate_risk(): running total and running max of risk (vulns x CVSS).
# Returns the total and the name of the highest-risk asset.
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
# write_report(): one line per asset (CVSS to 2 decimals), then the total
# and the top asset. The file is always closed.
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
# Entry point (guarded so the tests can import this file).
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    main()