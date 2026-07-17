from pathlib import Path
import hid
import time

VID = 0x258A
PID = 0x0049


class Replay:

    def __init__(self):

        self.base = Path(__file__).parent
        self.report_dir = self.base / "reports"

        self.delay = 1.0
        self.device = None

    def connect(self):

        devices = [
            d for d in hid.enumerate(VID, PID)
            if d["usage_page"] == 0xFF00
        ]

        if len(devices) < 3:
            raise Exception("Vendor interface not found")

        self.device = hid.device()
        self.device.open_path(devices[2]["path"])

        print("Connected.")
        print(f"Delay = {self.delay:.2f} seconds")

    def disconnect(self):

        if self.device:
            self.device.close()

    def send(self, idx):

        file = self.report_dir / f"report{idx:03}.bin"

        if not file.exists():
            print("Report does not exist.")
            return

        data = file.read_bytes()

        print(f"\nSending report {idx}")
        print("Header:", data[:16].hex(" "))

        result = self.device.send_feature_report(data)

        print("Returned:", result)

    def send_range(self, start, end):

        for i in range(start, end + 1):

            self.send(i)

            time.sleep(self.delay)

    def send_group(self, group):

        start = group * 4

        print(f"\n===== GROUP {group} =====")

        self.send_range(start, start + 3)

    def send_all(self):

        files = sorted(self.report_dir.glob("report*.bin"))

        for file in files:

            idx = int(file.stem.replace("report", ""))

            self.send(idx)

            time.sleep(self.delay)


# =========================================================

rgb = Replay()
rgb.connect()

while True:

    print("\n==============================")
    print("Replay Menu")
    print("==============================")
    print("1. Send Report")
    print("2. Send Range")
    print("3. Send Group (4 reports)")
    print("4. Send All")
    print("5. Change Delay")
    print("6. Exit")

    c = input("\nChoice: ")

    if c == "1":

        rgb.send(int(input("Report: ")))

    elif c == "2":

        s = int(input("Start: "))
        e = int(input("End: "))

        rgb.send_range(s, e)

    elif c == "3":

        g = int(input("Group: "))

        rgb.send_group(g)

    elif c == "4":

        rgb.send_all()

    elif c == "5":

        rgb.delay = float(input("Delay (seconds): "))

    elif c == "6":

        break

rgb.disconnect()