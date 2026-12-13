"""Auto-tests for asset_risk_report.py. Run:  python -m unittest -v"""
import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import asset_risk_report as arr

HERE = os.path.dirname(os.path.abspath(__file__))
HEADER = "asset,open_vulns,avg_cvss\n"


# ---------------------------------------------------------------------------
# read_data(): parsing, skipping, and every raise
# ---------------------------------------------------------------------------
class TestReadData(unittest.TestCase):
    def parse(self, body):
        return arr.read_data(io.StringIO(body))

    def test_valid_lines_return_typed_parallel_lists(self):
        names, vulns, cvss = self.parse(HEADER + "web-01,4,6.5\ndb-01,3,9.8\n")
        self.assertEqual(names, ["web-01", "db-01"])
        self.assertEqual(vulns, [4, 3])
        self.assertEqual(cvss, [6.5, 9.8])
        self.assertIsInstance(vulns[0], int)
        self.assertIsInstance(cvss[0], float)

    def test_name_whitespace_stripped(self):
        names, _, _ = self.parse(HEADER + "  web-01 ,4,6.5\n")
        self.assertEqual(names, ["web-01"])

    def test_skips_blank_and_comment_lines(self):
        names, _, _ = self.parse(HEADER + "# comment\n\nweb-01,4,6.5\n   \n")
        self.assertEqual(names, ["web-01"])

    def test_empty_file_raises_runtime(self):
        with self.assertRaises(RuntimeError):
            self.parse("")

    def test_header_only_raises_runtime(self):
        with self.assertRaises(RuntimeError):
            self.parse(HEADER + "# nothing here\n")

    def test_two_fields_raises_value(self):
        with self.assertRaises(ValueError):
            self.parse(HEADER + "mail-01,1\n")

    def test_non_numeric_raises_value(self):
        with self.assertRaises(ValueError):
            self.parse(HEADER + "web-02,abc,5.0\n")

    def test_float_vuln_count_raises_value(self):
        # int("2.0") fails -- vuln counts must be whole numbers
        with self.assertRaises(ValueError):
            self.parse(HEADER + "web-02,2.0,5.0\n")

    def test_negative_raises_value(self):
        with self.assertRaises(ValueError):
            self.parse(HEADER + "web-01,-1,5.0\n")

    def test_cvss_over_10_raises_value(self):
        with self.assertRaises(ValueError):
            self.parse(HEADER + "web-01,1,10.5\n")


# ---------------------------------------------------------------------------
# read_file(): missing file + file always closed
# ---------------------------------------------------------------------------
class TestReadFile(unittest.TestCase):
    def test_missing_file_raises_fnf(self):
        with self.assertRaises(FileNotFoundError):
            arr.read_file("definitely_missing_file.csv")

    def test_file_closed_even_when_read_data_raises(self):
        fake = io.StringIO(HEADER + "bad,line\n")
        with patch("builtins.open", return_value=fake):
            with self.assertRaises(ValueError):
                arr.read_file("x.csv")
        self.assertTrue(fake.closed, "finally block must close the file")

    def test_reads_sample_file(self):
        names, _, _ = arr.read_file(os.path.join(HERE, "assets.csv"))
        self.assertEqual(names, ["web-01", "db-01", "mail-01", "vpn-01"])


# ---------------------------------------------------------------------------
# calculate_risk(): accumulator + running max
# ---------------------------------------------------------------------------
class TestCalculateRisk(unittest.TestCase):
    def test_total_and_highest(self):
        total, top = arr.calculate_risk(
            ["web-01", "db-01", "mail-01", "vpn-01"], [4, 3, 1, 2], [6.5, 9.8, 5.0, 7.2])
        self.assertAlmostEqual(total, 74.8, places=2)
        self.assertEqual(top, "db-01")

    def test_tie_keeps_first(self):
        _, top = arr.calculate_risk(["a", "b"], [2, 1], [5.0, 10.0])
        self.assertEqual(top, "a")


# ---------------------------------------------------------------------------
# write_report(): exact output text
# ---------------------------------------------------------------------------
class TestWriteReport(unittest.TestCase):
    def test_report_content(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.txt")
            arr.write_report(path, ["web-01", "db-01"], [4, 3], [6.5, 9.8], 55.4, "db-01")
            with open(path) as f:
                got = f.read()
        lines = got.splitlines()
        # one line per asset: name, vuln count, CVSS to 2 decimals (layout and wording are yours)
        web = [l for l in lines if "web-01" in l]
        db = [l for l in lines if "db-01" in l and "6.50" not in l and "9.80" in l]
        self.assertTrue(web and "4" in web[0] and "6.50" in web[0], "missing web-01 line with 4 and 6.50:\n" + got)
        self.assertTrue(db and "3" in db[0], "missing db-01 line with 3 and 9.80:\n" + got)
        # total to 2 decimals, and the top asset's name
        self.assertIn("55.40", got, "total risk must be shown to 2 decimals")
        self.assertGreaterEqual(got.count("db-01"), 2, "top asset name must appear on its own line too")


# ---------------------------------------------------------------------------
# main(): retry loop end-to-end
# ---------------------------------------------------------------------------
class TestMain(unittest.TestCase):
    def setUp(self):
        self.old = os.getcwd()
        self.tmp = tempfile.mkdtemp()
        for f in ("assets.csv", "assets_bad_format.csv", "assets_empty.csv"):
            shutil.copy(os.path.join(HERE, f), self.tmp)
        os.chdir(self.tmp)

    def tearDown(self):
        os.chdir(self.old)
        shutil.rmtree(self.tmp)

    def run_main(self, answers):
        out = io.StringIO()
        with patch("builtins.input", side_effect=answers), redirect_stdout(out):
            arr.main()
        return out.getvalue()

    def test_retries_through_each_error_then_succeeds(self):
        out = self.run_main([
            "nope.csv", "r.txt",                 # FileNotFoundError
            "assets_bad_format.csv", "r.txt",    # ValueError
            "assets_empty.csv", "r.txt",         # RuntimeError
            "assets.csv", "report.txt",          # success
        ])
        # 3 failed attempts -> 3 printed messages (any wording), then a success line naming the report
        lines = [l for l in out.splitlines() if l.strip()]
        self.assertEqual(len(lines), 4, "expected 3 error lines + 1 success line, got:\n" + out)
        self.assertIn("report.txt", lines[-1], "success line should include the report file name")
        self.assertTrue(os.path.exists("report.txt"), "report.txt was not written")
        with open("report.txt") as f:
            report = f.read()
        self.assertIn("74.80", report)   # total, 2 decimals
        self.assertIn("db-01", report)   # top asset named


if __name__ == "__main__":
    unittest.main(verbosity=2)