from pathlib import Path
from collections import Counter, defaultdict
import csv
import json
import statistics
import math


class ProtocolAnalyzer:

    def __init__(self):

        self.base = Path(__file__).parent

        self.report_dir = self.base / "reports"

        self.analysis_dir = self.base / "protocol_analysis"

        self.analysis_dir.mkdir(exist_ok=True)

        self.reports = []

        self.headers = []

        self.payloads = []

        self.transactions = []

        self.header_signatures = Counter()

        self.header_types = defaultdict(list)

        self.changed_regions = []

        self.byte_change_frequency = []

        self.byte_statistics = {}

        self.constant_offsets = []

        self.variable_offsets = []

        self.counter_candidates = []

        self.commit_candidates = []

        self.init_candidates = []

        self.rgb_candidates = []

        self.payload_blocks = []

        self.phase_boundaries = []

        self.keymap = {}

        self.mapping = {}

        self.summary = {}

        self.report_length = 0

        self.header_length = 16

    # ============================================================
    # Loading
    # ============================================================

    def load_reports(self):
        print("=" * 70)
        print("Loading reports...")
        print("=" * 70)

        files = sorted(self.report_dir.glob("report*.bin"))

        if not files:
            raise FileNotFoundError(
                f"No reports found in:\n{self.report_dir}"
            )

        expected_size = None

        self.reports.clear()

        for index, file in enumerate(files):

            data = file.read_bytes()

            if expected_size is None:
                expected_size = len(data)

            if len(data) != expected_size:

                print(
                    f"[WARNING] {file.name} has size {len(data)} "
                    f"(expected {expected_size})"
                )

            self.reports.append({

                "index": index,

                "name": file.name,

                "path": file,

                "data": data,

                "length": len(data)

            })

        self.report_length = expected_size

        print(f"Loaded reports : {len(self.reports)}")
        print(f"Report length  : {self.report_length}")

        lengths = Counter(
            r["length"]
            for r in self.reports
        )

        print("\nLength distribution:")

        for length, count in sorted(lengths.items()):

            print(f"  {length} bytes : {count}")

        self.summary["reports"] = len(self.reports)
        self.summary["report_length"] = self.report_length

    def split_reports(self):
        print("=" * 70)
        print("Splitting reports...")
        print("=" * 70)

        self.headers.clear()
        self.payloads.clear()
        self.header_signatures.clear()
        self.header_types.clear()

        if not self.reports:
            raise RuntimeError("No reports loaded.")

        for report in self.reports:

            data = report["data"]

            header = data[:self.header_length]

            payload = data[self.header_length:]

            signature = header.hex().upper()

            report["header"] = header
            report["payload"] = payload
            report["signature"] = signature

            self.headers.append(header)

            self.payloads.append(payload)

            self.header_signatures[signature] += 1

            self.header_types[signature].append(report["index"])

        print(f"Headers extracted : {len(self.headers)}")
        print(f"Payloads extracted: {len(self.payloads)}")

        print("\nHeader length :", self.header_length)
        print("Payload length:", self.report_length - self.header_length)

        print("\nHeader signatures found:", len(self.header_signatures))

        for sig, count in self.header_signatures.most_common():

            print(f"{count:4}  {sig}")


    def analyze_headers(self):
        print("=" * 70)
        print("Analyzing headers...")
        print("=" * 70)

        outfile = self.analysis_dir / "header_analysis.csv"

        self.byte_statistics.clear()

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Byte",
                "UniqueValues",
                "Min",
                "Max",
                "Changes",
                "Values"
            ])

            for offset in range(self.header_length):

                values = [
                    report["header"][offset]
                    for report in self.reports
                ]

                unique = sorted(set(values))

                changes = 0

                for i in range(len(values)-1):

                    if values[i] != values[i+1]:
                        changes += 1

                self.byte_statistics[offset] = {

                    "unique": len(unique),

                    "values": unique,

                    "changes": changes

                }

                writer.writerow([
                    offset,
                    len(unique),
                    min(unique),
                    max(unique),
                    changes,
                    " ".join(f"{v:02X}" for v in unique)
                ])

                if len(unique) == 1:

                    self.constant_offsets.append(offset)

                else:

                    self.variable_offsets.append(offset)

        print("Header analysis complete.")

        print()

        print("Constant bytes :", self.constant_offsets)

        print("Variable bytes :", self.variable_offsets)

    def detect_header_types(self):
        

        print("=" * 70)
        print("Detecting header types...")
        print("=" * 70)

        outfile = self.analysis_dir / "header_types.csv"

        grouped = defaultdict(list)

        for report in self.reports:

            grouped[report["signature"]].append(report["index"])

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Signature",
                "Count",
                "First",
                "Last"
            ])

            for signature, reports in grouped.items():

                writer.writerow([

                    signature,

                    len(reports),

                    reports[0],

                    reports[-1]

                ])

        print(f"Unique signatures : {len(grouped)}")

        print()

        print("Most common signatures:")

        ordered = sorted(
            grouped.items(),
            key=lambda x: len(x[1]),
            reverse=True
        )

        for signature, reports in ordered[:10]:

            print(

                f"{len(reports):4} reports : {signature}"

            )

        self.header_types = grouped

    def detect_report_pairs(self):
        print("=" * 70)
        print("Detecting report pairs...")
        print("=" * 70)

        outfile = self.analysis_dir / "report_pairs.csv"

        self.transactions.clear()

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Transaction",
                "ReportA",
                "ReportB",
                "SignatureA",
                "SignatureB",
                "HeaderDiffs",
                "PayloadDiffs"
            ])

            transaction = 0

            i = 0

            while i < len(self.reports) - 1:

                a = self.reports[i]
                b = self.reports[i + 1]

                header_diff = []

                for j in range(self.header_length):

                    if a["header"][j] != b["header"][j]:

                        header_diff.append(j)

                payload_diff = []

                for j in range(len(a["payload"])):

                    if a["payload"][j] != b["payload"][j]:

                        payload_diff.append(j)

                pair = {

                    "transaction": transaction,

                    "report_a": i,

                    "report_b": i + 1,

                    "signature_a": a["signature"],

                    "signature_b": b["signature"],

                    "header_diff": header_diff,

                    "payload_diff": payload_diff,

                    "payload_changes": len(payload_diff)

                }

                self.transactions.append(pair)

                writer.writerow([

                    transaction,

                    i,

                    i + 1,

                    a["signature"],

                    b["signature"],

                    " ".join(map(str, header_diff)),

                    len(payload_diff)

                ])

                transaction += 1

                i += 2

        print(f"Detected {len(self.transactions)} transactions")

        print()

        print("Example transaction:")

        t = self.transactions[0]

        print("Report A :", t["report_a"])
        print("Report B :", t["report_b"])
        print("Header changes :", t["header_diff"])
        print("Payload changes :", t["payload_changes"])

    # ============================================================
    # Payload Analysis
    # ============================================================

    def analyze_payload(self):
        print("=" * 70)
        print("Analyzing payload...")
        print("=" * 70)

        outfile = self.analysis_dir / "payload_analysis.csv"

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "Unique",
                "Changes",
                "Min",
                "Max"
            ])

            self.byte_change_frequency = [0] * len(self.payloads[0])

            for offset in range(len(self.payloads[0])):

                values = []

                changes = 0

                previous = None

                for payload in self.payloads:

                    value = payload[offset]

                    values.append(value)

                    if previous is not None:

                        if value != previous:

                            changes += 1

                    previous = value

                self.byte_change_frequency[offset] = changes

                writer.writerow([

                    offset,

                    len(set(values)),

                    changes,

                    min(values),

                    max(values)

                ])

        print("Payload analysis complete.")
    def detect_changed_regions(self):
        print("=" * 70)
        print("Detecting changed regions...")
        print("=" * 70)

        outfile = self.analysis_dir / "changed_regions.csv"

        self.changed_regions.clear()

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Transaction",
                "Region",
                "Start",
                "End",
                "Length"
            ])

            for transaction in self.transactions:

                a = self.reports[transaction["report_a"]]["payload"]
                b = self.reports[transaction["report_b"]]["payload"]

                changed = []

                for i in range(len(a)):

                    if a[i] != b[i]:
                        changed.append(i)

                if not changed:
                    continue

                regions = []

                start = changed[0]
                end = changed[0]

                for offset in changed[1:]:

                    if offset == end + 1:

                        end = offset

                    else:

                        regions.append((start, end))

                        start = offset
                        end = offset

                regions.append((start, end))

                transaction["regions"] = regions

                self.changed_regions.extend(regions)

                for index, (s, e) in enumerate(regions):

                    writer.writerow([
                        transaction["transaction"],
                        index,
                        s,
                        e,
                        e - s + 1
                    ])

        print(f"Detected {len(self.changed_regions)} regions")

    def detect_payload_blocks(self):

        print("=" * 70)
        print("Detecting payload blocks...")
        print("=" * 70)

        outfile = self.analysis_dir / "payload_blocks.csv"

        counts = Counter()

        for start, end in self.changed_regions:

            counts[(start, end)] += 1

        self.payload_blocks = []

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Start",
                "End",
                "Length",
                "Occurrences"
            ])

            ordered = sorted(
                counts.items(),
                key=lambda x: x[1],
                reverse=True
            )

            for (start, end), occur in ordered:

                length = end - start + 1

                self.payload_blocks.append({

                    "start": start,

                    "end": end,

                    "length": length,

                    "count": occur

                })

                writer.writerow([
                    start,
                    end,
                    length,
                    occur
                ])

        print()

        print("Top payload blocks:\n")

        for block in self.payload_blocks[:15]:

            print(
                f"{block['start']:4}-{block['end']:4} "
                f"({block['length']:3} bytes)"
                f"  seen {block['count']} times"
            )

    def detect_rgb_candidates(self):

        print("=" * 70)
        print("Detecting RGB candidates...")
        print("=" * 70)

        outfile = self.analysis_dir / "rgb_candidates.csv"

        self.rgb_candidates.clear()

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "Unique",
                "Changes",
                "Neighbors",
                "Score"
            ])

            payload_len = len(self.payloads[0])

            for offset in range(payload_len):

                values = [p[offset] for p in self.payloads]

                unique = len(set(values))

                changes = 0

                for i in range(len(values)-1):

                    if values[i] != values[i+1]:
                        changes += 1

                neighbor_score = 0

                if offset > 0:

                    left = 0

                    for i in range(len(self.payloads)-1):

                        if (self.payloads[i][offset-1] !=
                            self.payloads[i+1][offset-1]):

                            left += 1

                    if abs(left-changes) < 5:
                        neighbor_score += 1

                if offset < payload_len-1:

                    right = 0

                    for i in range(len(self.payloads)-1):

                        if (self.payloads[i][offset+1] !=
                            self.payloads[i+1][offset+1]):

                            right += 1

                    if abs(right-changes) < 5:
                        neighbor_score += 1

                score = (
                    unique * 2 +
                    changes +
                    neighbor_score * 20
                )

                if score > 40:

                    self.rgb_candidates.append({

                        "offset": offset,

                        "score": score,

                        "changes": changes,

                        "unique": unique

                    })

                    writer.writerow([

                        offset,

                        unique,

                        changes,

                        neighbor_score,

                        score

                    ])

            self.rgb_candidates.sort(
            key=lambda x: x["score"],
            reverse=True
            )

            print()

            print("Top RGB candidates\n")

            for c in self.rgb_candidates[:20]:

                print(
                    f"{c['offset']:4}  "
                    f"Score={c['score']:4}  "
                    f"Changes={c['changes']:4}"
                )
    # ============================================================
    # Protocol Analysis
    # ============================================================

    def detect_transactions(self):

        print("=" * 70)
        print("Detecting transactions...")
        print("=" * 70)

        outfile = self.analysis_dir / "transactions.csv"

        self.transactions.clear()

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Transaction",
                "Start",
                "End",
                "Reports",
                "HeaderTypes"
            ])

            transaction = []

            previous = None

            tid = 0

            for report in self.reports:

                sig = report["signature"]

                if previous is None:

                    transaction.append(report)

                    previous = sig

                    continue

                if sig != previous:

                    transaction.append(report)

                else:

                    if transaction:

                        start = transaction[0]["index"]

                        end = transaction[-1]["index"]

                        signatures = list({

                            r["signature"]
                            for r in transaction

                        })

                        self.transactions.append({

                            "id": tid,

                            "reports": transaction,

                            "start": start,

                            "end": end,

                            "count": len(transaction),

                            "signatures": signatures

                        })

                        writer.writerow([

                            tid,

                            start,

                            end,

                            len(transaction),

                            "|".join(signatures)

                        ])

                        tid += 1

                    transaction = [report]

                previous = sig

            #
            # last one
            #

            if transaction:

                start = transaction[0]["index"]

                end = transaction[-1]["index"]

                signatures = list({

                    r["signature"]
                    for r in transaction

                })

                self.transactions.append({

                    "id": tid,

                    "reports": transaction,

                    "start": start,

                    "end": end,

                    "count": len(transaction),

                    "signatures": signatures

                })

                writer.writerow([

                    tid,

                    start,

                    end,

                    len(transaction),

                    "|".join(signatures)

                ])

        print()

        print("Transactions found :", len(self.transactions))

        print()

        counts = Counter(
            t["count"]
            for t in self.transactions
        )

        print("Transaction sizes\n")

        for size, amount in sorted(counts.items()):

            print(f"{size} reports : {amount}")

    def detect_commit_packets(self):

        print("=" * 70)
        print("Searching for commit packets...")
        print("=" * 70)

        outfile = self.analysis_dir / "commit_candidates.csv"

        self.commit_candidates.clear()

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Report",
                "HeaderDiff",
                "PayloadDiff",
                "Confidence"
            ])

            for i in range(len(self.reports)-1):

                a = self.reports[i]
                b = self.reports[i+1]

                header = 0
                payload = 0

                for j in range(self.header_length):

                    if a["header"][j] != b["header"][j]:
                        header += 1

                for j in range(len(a["payload"])):

                    if a["payload"][j] != b["payload"][j]:
                        payload += 1

                #
                # payload almost unchanged
                # header changed
                #

                confidence = 0

                if header > 0:
                    confidence += 40

                if payload < 5:
                    confidence += 60

                if confidence >= 80:

                    self.commit_candidates.append({

                        "report": i,

                        "confidence": confidence,

                        "header": header,

                        "payload": payload

                    })

                    writer.writerow([

                        i,

                        header,

                        payload,

                        confidence

                    ])

        print(f"Commit candidates: {len(self.commit_candidates)}")

    def detect_init_packets(self):

        print("=" * 70)
        print("Searching initialization packets...")
        print("=" * 70)

        outfile = self.analysis_dir / "init_packets.csv"

        self.init_candidates.clear()

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Report",
                "ChangedBytes"
            ])

            baseline = self.reports[0]["payload"]

            for index, report in enumerate(self.reports):

                payload = report["payload"]

                changed = 0

                for a, b in zip(baseline, payload):

                    if a != b:
                        changed += 1

                #
                # first packets usually differ a lot
                #

                if changed > 200:

                    self.init_candidates.append(index)

                    writer.writerow([

                        index,

                        changed

                    ])

        print(
            "Initialization candidates:",
            len(self.init_candidates)
        )

    def detect_counters(self):

        print("=" * 70)
        print("Searching counters...")
        print("=" * 70)

        outfile = self.analysis_dir / "counter_candidates.csv"

        self.counter_candidates.clear()

        payload_length = len(self.payloads[0])

        with open(outfile, "w", newline="") as f:

            writer = csv.writer(f)

            writer.writerow([
                "Offset",
                "Increasing",
                "Decreasing",
                "Wraps"
            ])

            for offset in range(self.header_length + payload_length):

                values = []

                for report in self.reports:

                    if offset < self.header_length:

                        values.append(

                            report["header"][offset]

                        )

                    else:

                        values.append(

                            report["payload"][
                                offset-self.header_length
                            ]

                        )

                inc = 0
                dec = 0
                wraps = 0

                for i in range(len(values)-1):

                    if values[i+1] > values[i]:

                        inc += 1

                    elif values[i+1] < values[i]:

                        dec += 1

                        if values[i] > 200 and values[i+1] < 20:

                            wraps += 1

                #
                # probable counter
                #

                if inc > 50 or wraps > 0:

                    self.counter_candidates.append({

                        "offset": offset,

                        "inc": inc,

                        "dec": dec,

                        "wraps": wraps

                    })

                    writer.writerow([

                        offset,

                        inc,

                        dec,

                        wraps

                    ])

        print(

            "Counter candidates:",

            len(self.counter_candidates)

        )

    def detect_checksums(self):
        pass

    # ============================================================
    # State Machine
    # ============================================================

    def detect_phases(self):
        pass

    def detect_state_transitions(self):
        pass

    def build_keymap(self):
        pass

    # ============================================================
    # Export
    # ============================================================

    def export_summary(self):
        pass

    def export_transactions(self):
        pass

    def export_regions(self):
        pass

    def export_mapping(self):
        pass

    def export_json(self):
        pass

    # ============================================================
    # Driver
    # ============================================================

    def run(self):

        print()
        print("=" * 70)
        print("PROTOCOL ANALYZER")
        print("=" * 70)
        print()

        # ----------------------------------------------------
        # Loading
        # ----------------------------------------------------

        self.load_reports()

        self.split_reports()

        # ----------------------------------------------------
        # Header Analysis
        # ----------------------------------------------------

        self.analyze_headers()

        self.detect_header_types()

        self.detect_report_pairs()

        # ----------------------------------------------------
        # Payload Analysis
        # ----------------------------------------------------

        self.analyze_payload()

        self.detect_changed_regions()

        self.detect_payload_blocks()

        self.detect_rgb_candidates()

        # ----------------------------------------------------
        # Protocol Analysis
        # ----------------------------------------------------

        self.detect_transactions()

        # (Coming next)
        self.detect_commit_packets()
        self.detect_init_packets()
        self.detect_counters()
        # self.detect_checksums()

        # ----------------------------------------------------
        # State Machine
        # ----------------------------------------------------

        # (Coming later)
        # self.detect_phases()
        # self.detect_state_transitions()
        # self.build_keymap()

        # ----------------------------------------------------
        # Export
        # ----------------------------------------------------

        self.export_summary()

        self.export_transactions()

        self.export_regions()

        self.export_mapping()

        self.export_json()

        print()
        print("=" * 70)
        print("PROTOCOL ANALYSIS COMPLETE")
        print("=" * 70)