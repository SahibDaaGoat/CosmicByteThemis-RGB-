from pathlib import Path
from dataclasses import dataclass


@dataclass
class Report:

    index: int
    filename: str
    path: Path

    data: bytes

    header: bytes
    payload: bytes

    length: int
    report_id: int


class Parser:

    def __init__(self, reports_dir="reports"):

        self.base = Path(__file__).parent
        self.reports_dir = self.base / reports_dir

        self.reports = []

    def parse(self):

        if not self.reports_dir.exists():
            raise FileNotFoundError(
                f"{self.reports_dir} does not exist."
            )

        files = sorted(self.reports_dir.glob("report*.bin"))

        for i, file in enumerate(files):

            data = file.read_bytes()

            report = Report(

                index=i,

                filename=file.name,

                path=file,

                data=data,

                header=data[:16],

                payload=data[16:],

                length=len(data),

                report_id=data[0]

            )

            self.reports.append(report)

        return self.reports


if __name__ == "__main__":

    parser = Parser()

    reports = parser.parse()

    print("=" * 60)
    print("REPORT SUMMARY")
    print("=" * 60)

    print("Reports :", len(reports))

    if reports:

        print()
        print("First Report")
        print("----------------------------")

        r = reports[0]

        print("Index      :", r.index)
        print("Filename   :", r.filename)
        print("Length     :", r.length)
        print("Report ID  :", r.report_id)
        print("Header     :", r.header.hex(" "))
        print("Payload    :", len(r.payload), "bytes")

        print()

        print("Last Report")
        print("----------------------------")

        r = reports[-1]

        print("Index      :", r.index)
        print("Filename   :", r.filename)
        print("Length     :", r.length)
        print("Report ID  :", r.report_id)
        print("Header     :", r.header.hex(" "))