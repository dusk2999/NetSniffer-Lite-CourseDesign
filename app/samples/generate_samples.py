from __future__ import annotations

from pathlib import Path

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap


def build_demo_packets():
    client_mac = "02:00:5e:00:53:10"
    gateway_mac = "02:00:5e:00:53:01"

    arp = (
        Ether(src=client_mac, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=client_mac, psrc="192.168.1.10", hwdst="00:00:00:00:00:00", pdst="192.168.1.1")
    )
    icmp = Ether(src=client_mac, dst=gateway_mac) / IP(src="192.168.1.10", dst="8.8.8.8") / ICMP(type=8, code=0)
    dns = (
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    http = (
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=50123, dport=80, flags="PA", seq=1000, ack=1)
        / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: NetSniffer-Lite\r\n\r\n")
    )
    dhcp = (
        Ether(src=client_mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=_mac_to_bytes(client_mac), xid=0x12345678)
        / DHCP(options=[("message-type", "discover"), ("hostname", "netsniffer-lite"), "end"])
    )
    rip_payload = _rip_response_payload()
    rip = (
        Ether(src=gateway_mac, dst="01:00:5e:00:00:09")
        / IP(src="192.168.1.1", dst="224.0.0.9")
        / UDP(sport=520, dport=520)
        / Raw(rip_payload)
    )
    ospf = (
        Ether(src=gateway_mac, dst="01:00:5e:00:00:05")
        / IP(src="10.0.0.1", dst="224.0.0.5", proto=89)
        / Raw(_ospf_hello_payload())
    )

    packets = [arp, icmp, dns, http, dhcp, rip, ospf]
    for index, packet in enumerate(packets):
        packet.time = 1_780_000_000 + index
    return packets


def write_demo_pcap(path: str | Path | None = None) -> Path:
    output = Path(path) if path is not None else default_demo_pcap_path()
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), build_demo_packets())
    return output


def default_demo_pcap_path() -> Path:
    return Path(__file__).with_name("demo_all_protocols.pcap")


def ensure_demo_pcap() -> Path:
    output = default_demo_pcap_path()
    if not output.exists():
        write_demo_pcap(output)
    return output


def _rip_response_payload() -> bytes:
    command = bytes([2, 2, 0, 0])
    route_entry = b"".join(
        [
            (2).to_bytes(2, "big"),
            (0).to_bytes(2, "big"),
            bytes([10, 10, 0, 0]),
            bytes([255, 255, 0, 0]),
            bytes([192, 168, 1, 1]),
            (1).to_bytes(4, "big"),
        ]
    )
    return command + route_entry


def _mac_to_bytes(mac: str) -> bytes:
    return bytes(int(part, 16) for part in mac.split(":"))


def _ospf_hello_payload() -> bytes:
    hello_body = b"".join(
        [
            bytes([255, 255, 255, 0]),
            (10).to_bytes(2, "big"),
            bytes([2, 1]),
            (40).to_bytes(4, "big"),
            bytes([10, 0, 0, 1]),
            bytes([0, 0, 0, 0]),
            bytes([10, 0, 0, 2]),
        ]
    )
    packet_length = 24 + len(hello_body)
    header = b"".join(
        [
            bytes([2, 1]),
            packet_length.to_bytes(2, "big"),
            bytes([1, 1, 1, 1]),
            bytes([0, 0, 0, 0]),
            (0).to_bytes(2, "big"),
            (0).to_bytes(2, "big"),
            bytes(8),
        ]
    )
    return header + hello_body


if __name__ == "__main__":
    print(write_demo_pcap())
