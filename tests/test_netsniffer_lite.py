from __future__ import annotations

import csv
import json
import subprocess
import sys

from scapy.utils import rdpcap, wrpcap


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


def _layer_names(record):
    return {layer.name for layer in record.layers}


def _field_blob(record):
    chunks = [record.src, record.dst, record.protocol, record.info]
    for layer in record.layers:
        chunks.append(layer.name)
        for field in layer.fields:
            chunks.append(field.name)
            chunks.append(field.value)
            for child in field.children:
                chunks.append(child.name)
                chunks.append(child.value)
    return " ".join(chunks)


def test_demo_packets_cover_required_protocols():
    from app.core.parser import parse_packet
    from app.samples.generate_samples import build_demo_packets

    records = [parse_packet(packet, index + 1) for index, packet in enumerate(build_demo_packets())]

    seen = set()
    for record in records:
        seen.add(record.protocol)
        seen.update(_layer_names(record))

    assert REQUIRED_PROTOCOLS <= seen
    assert all(record.raw_bytes for record in records)
    assert any(record.protocol == "HTTP" and "GET" in record.info for record in records)
    assert any(record.protocol == "DNS" and "example.com" in _field_blob(record) for record in records)
    assert any(record.protocol == "DHCP" and "Discover" in _field_blob(record) for record in records)
    assert any(record.protocol == "RIP" and "Route Entry" in _field_blob(record) for record in records)
    assert any(record.protocol == "OSPF" and "Router ID" in _field_blob(record) for record in records)


def test_filter_searches_columns_and_protocol_tree():
    from app.core.filters import filter_records
    from app.core.parser import parse_packet
    from app.samples.generate_samples import build_demo_packets

    records = [parse_packet(packet, index + 1) for index, packet in enumerate(build_demo_packets())]

    assert {record.protocol for record in filter_records(records, protocol="DNS")} == {"DNS"}
    http_matches = filter_records(records, protocol="All", keyword="Host")
    assert any(record.protocol == "HTTP" for record in http_matches)
    ip_matches = filter_records(records, protocol="All", keyword="192.168.1.10")
    assert ip_matches


def test_filter_matches_protocol_layers_not_only_top_level():
    from app.core.filters import filter_records
    from app.core.parser import parse_packet
    from app.samples.generate_samples import build_demo_packets

    records = [parse_packet(packet, index + 1) for index, packet in enumerate(build_demo_packets())]

    tcp_matches = filter_records(records, protocol="TCP")
    udp_matches = filter_records(records, protocol="UDP")
    ip_matches = filter_records(records, protocol="IP")

    assert any(record.protocol == "HTTP" for record in tcp_matches)
    assert {"DNS", "DHCP", "RIP"} <= {record.protocol for record in udp_matches}
    assert {record.protocol for record in ip_matches} >= {"ICMP", "DNS", "HTTP", "DHCP", "RIP", "OSPF"}


def test_export_csv_and_json(tmp_path):
    from app.core.exporter import export_csv, export_json
    from app.core.parser import parse_packet
    from app.samples.generate_samples import build_demo_packets

    records = [parse_packet(packet, index + 1) for index, packet in enumerate(build_demo_packets())]
    csv_path = tmp_path / "packets.csv"
    json_path = tmp_path / "packets.json"

    export_csv(records, csv_path)
    export_json(records, json_path)

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0].keys() >= {"No", "Time", "Source", "Destination", "Protocol", "Length", "Info"}
    assert any(row["Protocol"] == "HTTP" for row in rows)

    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload[0].keys() >= {"no", "time", "src", "dst", "protocol", "length", "info", "layers", "raw_hex"}
    assert any(item["protocol"] == "DNS" for item in payload)


def test_sample_pcap_roundtrip(tmp_path):
    from app.core.parser import parse_packet
    from app.samples.generate_samples import build_demo_packets, write_demo_pcap

    pcap_path = tmp_path / "demo_all_protocols.pcap"
    write_demo_pcap(pcap_path)

    packets = rdpcap(str(pcap_path))
    records = [parse_packet(packet, index + 1) for index, packet in enumerate(packets)]

    assert len(records) >= 7
    assert {"ARP", "ICMP", "DNS", "HTTP", "DHCP", "RIP", "OSPF"} <= {record.protocol for record in records}


def test_ospf_sample_length_field_matches_payload_size():
    from app.samples.generate_samples import _ospf_hello_payload

    payload = _ospf_hello_payload()

    assert int.from_bytes(payload[2:4], "big") == len(payload)


def test_load_pcap_records_limits_large_import(tmp_path):
    from app.core.pcap_loader import load_pcap_records
    from app.samples.generate_samples import build_demo_packets

    packets = build_demo_packets() * 150
    pcap_path = tmp_path / "large-demo.pcap"
    wrpcap(str(pcap_path), packets)

    records = load_pcap_records(pcap_path, max_packets=1000)

    assert len(records) == 1000
    assert records[0].protocol == "ARP"
    assert records[-1].no == 1000


def test_capture_worker_stop_requests_async_sniffer_shutdown(monkeypatch):
    import app.core.capture as capture_module
    from app.core.capture import CaptureWorker
    from app.samples.generate_samples import build_demo_packets

    calls: dict[str, object] = {}

    class FakeAsyncSniffer:
        def __init__(self, iface, filter, store, prn):
            calls["iface"] = iface
            calls["filter"] = filter
            calls["store"] = store
            calls["prn"] = prn
            calls["instance"] = self
            self.stop_calls = 0

        def start(self):
            calls["started"] = True
            calls["prn"](build_demo_packets()[1])

        def stop(self):
            self.stop_calls += 1
            calls["stop_calls"] = self.stop_calls

    monkeypatch.setattr(capture_module, "AsyncSniffer", FakeAsyncSniffer)
    monkeypatch.setattr(CaptureWorker, "msleep", lambda self, _ms: setattr(self, "_stopping", True))

    worker = CaptureWorker("demo-iface", "icmp")
    worker.run()
    worker.stop()

    assert calls["iface"] == "demo-iface"
    assert calls["filter"] == "icmp"
    assert calls["store"] is False
    assert calls["started"] is True
    assert worker._counter == 1
    assert calls["stop_calls"] == 2


def test_list_interface_options_uses_friendly_windows_labels(monkeypatch):
    import app.core.capture as capture_module

    raw_devices = [
        r"\Device\NPF_{D2D5C81E-2BE9-4094-81BB-E8FC852BD6BF}",
        r"\Device\NPF_{5BDC4581-E9D4-44EA-88F5-3C2C441C4A0E}",
    ]
    windows_devices = [
        {
            "guid": "{D2D5C81E-2BE9-4094-81BB-E8FC852BD6BF}",
            "name": "以太网",
            "description": "Realtek Gaming 2.5GbE Family Controller",
        },
        {
            "guid": "{5BDC4581-E9D4-44EA-88F5-3C2C441C4A0E}",
            "name": "WLAN",
            "description": "MediaTek Wi-Fi 6E MT7922 160MHz Wireless LAN Card",
        },
    ]

    monkeypatch.setattr(capture_module, "get_if_list", lambda: raw_devices)
    monkeypatch.setattr(capture_module, "get_windows_if_list", lambda: windows_devices, raising=False)

    options = capture_module.list_interface_options()

    assert [option.capture_name for option in options] == raw_devices
    assert options[0].display_name == "以太网 - Realtek Gaming 2.5GbE Family Controller"
    assert options[1].display_name == "WLAN - MediaTek Wi-Fi 6E MT7922 160MHz Wireless LAN Card"


def test_main_smoke_test_command():
    result = subprocess.run(
        [sys.executable, "main.py", "--smoke-test"],
        check=False,
        capture_output=True,
        text=True,
        timeout=20,
    )

    assert result.returncode == 0, result.stderr
    assert "NetSniffer Lite smoke test passed" in result.stdout
