from parser import Parser
from pathlib import Path
from collections import Counter
import csv
import json
import sys
import math
from collections import defaultdict

class Analyzer:

    def __init__(self):

        self.reports = Parser().parse()

        self.base = Path(__file__).parent

        self.analysis = self.base / "analysis"

        self.analysis.mkdir(exist_ok=True)

        self.length = self.reports[0].length

    # =====================================================

    def summary(self):

        print("=" * 60)
        print("CAPTURE SUMMARY")
        print("=" * 60)

        print("Reports :", len(self.reports))
        print("Length  :", self.length)

        ids = Counter(r.report_id for r in self.reports)

        print("Report IDs :", dict(ids))

        outfile = self.analysis / "summary.txt"

        with open(outfile, "w") as f:

            f.write("Capture Summary\n")
            f.write("=====================\n")
            f.write(f"Reports : {len(self.reports)}\n")
            f.write(f"Length  : {self.length}\n")
            f.write(f"Report IDs : {dict(ids)}\n")

        print("\nSaved:", outfile)

    # =====================================================

    def transitions(self):

        outfile = self.analysis / "transitions.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "From",
                "To",
                "ChangedCount",
                "ChangedOffsets"
            ])

            total = 0

            for i in range(len(self.reports) - 1):

                a = self.reports[i].data
                b = self.reports[i + 1].data

                changed = []

                for offset, (x, y) in enumerate(zip(a, b)):

                    if x != y:
                        changed.append(offset)

                writer.writerow([
                    i,
                    i + 1,
                    len(changed),
                    " ".join(map(str, changed))
                ])

                total += 1

        print(f"Generated {total} transitions")

    # =====================================================

    def statistics(self):

        outfile = self.analysis / "byte_statistics.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "UniqueValues",
                "Min",
                "Max"
            ])

            for offset in range(self.length):

                values = [
                    r.data[offset]
                    for r in self.reports
                ]

                unique = sorted(set(values))

                writer.writerow([
                    offset,
                    len(unique),
                    min(unique),
                    max(unique)
                ])

        print("Saved:", outfile)

    # =====================================================

    def headers(self):

        outfile = self.analysis / "headers.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            header = ["Report"]

            for i in range(16):
                header.append(f"B{i}")

            writer.writerow(header)

            for r in self.reports:

                row = [r.index]

                row.extend(r.header)

                writer.writerow(row)

        print("Saved:", outfile)

    # =====================================================

    def constants(self):

        outfile = self.analysis / "constant_bytes.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "Value"
            ])

            count = 0

            for offset in range(self.length):

                values = {
                    r.data[offset]
                    for r in self.reports
                }

                if len(values) == 1:

                    writer.writerow([
                        offset,
                        list(values)[0]
                    ])

                    count += 1

        print("Constant bytes:", count)

    # =====================================================

    def changing(self):

        outfile = self.analysis / "changing_bytes.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "UniqueValues"
            ])

            count = 0

            for offset in range(self.length):

                values = {
                    r.data[offset]
                    for r in self.reports
                }

                if len(values) > 1:

                    writer.writerow([
                        offset,
                        len(values)
                    ])

                    count += 1

        print("Changing bytes:", count)

    # =====================================================

    def export_json(self):

        outfile = self.analysis / "reports.json"

        data = []

        for r in self.reports:

            data.append({

                "index": r.index,

                "length": r.length,

                "report_id": r.report_id,

                "header": r.header.hex(),

            })

        with open(outfile, "w") as f:

            json.dump(data, f, indent=4)

        print("Saved:", outfile)

    # =====================================================

    def rgb_detector(self):

        outfile = self.analysis / "rgb_candidates.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "Unique",
                "Changes",
                "Score"
            ])

            print("\nSearching RGB candidates...\n")

            for offset in range(self.length):

                values = [
                    r.data[offset]
                    for r in self.reports
            ]

            unique = len(set(values))

            changes = 0

            for i in range(len(values)-1):

                if values[i] != values[i+1]:
                    changes += 1

            score = changes * unique

            if score > 5:

                writer.writerow([
                    offset,
                    unique,
                    changes,
                    score
                ])

        print("Saved:", outfile)

    def counter_detector(self):

        outfile = self.analysis / "counter_candidates.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
            "Offset",
            "Increasing",
            "Decreasing"
            ])

            print("\nSearching counters...\n")

            for offset in range(self.length):
                values = [
                    r.data[offset]
                    for r in self.reports
            ]

                inc = 0
                dec = 0

                for i in range(len(values)-1):

                    if values[i+1] > values[i]:
                        inc += 1

                    elif values[i+1] < values[i]:
                        dec += 1

                if inc > 20 or dec > 20:

                    writer.writerow([
                        offset,
                        inc,
                        dec
                ])

            print("Saved:", outfile)

    def entropy(self):

        outfile = self.analysis / "entropy.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "Entropy"
            ])

            for offset in range(self.length):

                values = [
                    r.data[offset]
                    for r in self.reports
            ]

                freq = Counter(values)

                total = len(values)

                ent = 0

                for c in freq.values():

                    p = c / total

                    ent -= p * math.log2(p)

                writer.writerow([
                    offset,
                    round(ent,4)
            ])

                print("Saved:", outfile)

    def header_detector(self):

        outfile = self.analysis / "header_analysis.csv"

        with open(outfile,"w",newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Byte",
                "Unique",
                "Values"
            ])
            for i in range(32):
                values = sorted({
                    r.data[i]
                    for r in self.reports
            })
            writer.writerow([
                i,
                len(values),
                " ".join(
                    f"{v:02X}"
                    for v in values
                )
            ])

        print("Saved:",outfile)


    def transition_heatmap(self):

        counts = [0]*self.length

        for i in range(len(self.reports)-1):

            a = self.reports[i].data
            b = self.reports[i+1].data

            for j in range(self.length):

                if a[j]!=b[j]:

                    counts[j]+=1

        outfile=self.analysis/"transition_heatmap.csv"

        with open(outfile,"w",newline="") as f:

            writer=csv.writer(f)

            writer.writerow([
                "Offset",
                "Changes"
            ])

            for i,c in enumerate(counts):

                writer.writerow([
                i,
                c
            ])

        print("Saved:",outfile)
    # =========================================================
    def run_all(self):

        print()

        self.summary()

        self.headers()

        self.statistics()

        self.constants()

        self.changing()

        self.transitions()

        self.export_json()
        
        self.rgb_detector()
        self.counter_detector()
        self.entropy()
        self.header_detector()
        self.transition_heatmap()

        print("\nDone.")

if __name__ == "__main__":

    analyzer = Analyzer()

    if len(sys.argv) == 1:

        print()

        print("Usage")

        print("------")

        print("python analyzer.py summary")

        print("python analyzer.py headers")

        print("python analyzer.py stats")

        print("python analyzer.py transitions")

        print("python analyzer.py constants")

        print("python analyzer.py changing")

        print("python analyzer.py json")

        print("python analyzer.py all")

        sys.exit()

    cmd = sys.argv[1].lower()

    if cmd == "summary":
        analyzer.summary()

    elif cmd == "headers":
        analyzer.headers()

    elif cmd == "stats":
        analyzer.statistics()

    elif cmd == "transitions":
        analyzer.transitions()

    elif cmd == "constants":
        analyzer.constants()

    elif cmd == "changing":
        analyzer.changing()

    elif cmd == "json":
        analyzer.export_json()

    elif cmd == "all":
        analyzer.run_all()
    elif cmd == "rgb":
        analyzer.rgb_detector()

    elif cmd == "counter":
        analyzer.counter_detector()

    elif cmd == "entropy":
        analyzer.entropy()

    elif cmd == "header":
        analyzer.header_detector()

    elif cmd == "heatmap":
        analyzer.transition_heatmap()
    else:
        print("Unknown command.")