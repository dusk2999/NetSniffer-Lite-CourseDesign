from __future__ import annotations

import argparse
import sys

from app.core.parser import parse_packets
from app.samples.generate_samples import build_demo_packets, ensure_demo_pcap


REQUIRED_PROTOCOLS = {
    "Ethernet",
    "IP",
    "ARP",
    "ICMP",
    "TCP",
    "UDP",
    "OSPF",
    "RIP",
    "DNS",
    "DHCP",
    "HTTP",
}


def run_smoke_test() -> int:
    ensure_demo_pcap()
    records = parse_packets(build_demo_packets())
    seen = {record.protocol for record in records}
    for record in records:
        seen.update(layer.name for layer in record.layers)
    missing = REQUIRED_PROTOCOLS - seen
    if missing:
        print(f"NetSniffer Lite smoke test failed, missing: {sorted(missing)}", file=sys.stderr)
        return 1
    print("NetSniffer Lite smoke test passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="NetSniffer Lite")
    parser.add_argument("--smoke-test", action="store_true", help="Run parser/sample smoke test without opening Qt")
    args = parser.parse_args()
    if args.smoke_test:
        return run_smoke_test()

    from PySide6.QtWidgets import QApplication

    from app.ui.main_window import MainWindow

    ensure_demo_pcap()
    qt_app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return qt_app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
