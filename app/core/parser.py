from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address
from typing import Iterable

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

from app.core.models import FieldItem, LayerItem, PacketRecord


IP_PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    89: "OSPF",
}

DHCP_MESSAGE_TYPES = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "Ack",
    6: "Nak",
    7: "Release",
    8: "Inform",
}


def parse_packets(packets: Iterable[Packet]) -> list[PacketRecord]:
    return [parse_packet(packet, index + 1) for index, packet in enumerate(packets)]


def parse_packet(packet: Packet, no: int) -> PacketRecord:
    try:
        return _parse_packet(packet, no)
    except Exception as exc:  # A bad packet must not stop live capture.
        raw_bytes = _packet_bytes(packet)
        return PacketRecord(
            no=no,
            time=_packet_time(packet),
            src="?",
            dst="?",
            protocol="Raw",
            length=len(raw_bytes),
            info=f"Parse error: {exc}",
            layers=[LayerItem("Raw", [FieldItem("Error", str(exc))])],
            raw_bytes=raw_bytes,
        )


def _parse_packet(packet: Packet, no: int) -> PacketRecord:
    raw_bytes = _packet_bytes(packet)
    packet_time = getattr(packet, "time", None)
    if raw_bytes:
        try:
            packet = Ether(raw_bytes) if Ether in packet else IP(raw_bytes) if IP in packet else packet
            if packet_time is not None:
                packet.time = packet_time
        except Exception:
            pass
    layers: list[LayerItem] = [
        LayerItem(
            "Frame",
            [
                FieldItem("Number", str(no)),
                FieldItem("Captured Time", _packet_time(packet)),
                FieldItem("Frame Length", f"{len(raw_bytes)} bytes"),
            ],
        )
    ]
    src = "?"
    dst = "?"
    protocol = "Raw"
    info = packet.summary()

    if Ether in packet:
        ether = packet[Ether]
        src = ether.src
        dst = ether.dst
        layers.append(
            LayerItem(
                "Ethernet",
                [
                    FieldItem("Destination MAC", ether.dst),
                    FieldItem("Source MAC", ether.src),
                    FieldItem("EtherType", f"0x{int(ether.type):04x}"),
                ],
            )
        )

    if ARP in packet:
        arp = packet[ARP]
        src = arp.psrc
        dst = arp.pdst
        protocol = "ARP"
        op = "who-has" if int(arp.op) == 1 else "is-at" if int(arp.op) == 2 else str(arp.op)
        info = f"ARP {op} {arp.pdst} tell {arp.psrc}"
        layers.append(
            LayerItem(
                "ARP",
                [
                    FieldItem("Opcode", f"{op} ({int(arp.op)})"),
                    FieldItem("Sender MAC", arp.hwsrc),
                    FieldItem("Sender IP", arp.psrc),
                    FieldItem("Target MAC", arp.hwdst),
                    FieldItem("Target IP", arp.pdst),
                ],
            )
        )
        return _record(no, packet, src, dst, protocol, info, layers, raw_bytes)

    if IP in packet:
        ip = packet[IP]
        src = ip.src
        dst = ip.dst
        ip_proto = int(ip.proto)
        protocol = IP_PROTOCOL_NAMES.get(ip_proto, f"IP/{ip_proto}")
        info = f"{src} -> {dst} {protocol}"
        layers.append(
            LayerItem(
                "IP",
                [
                    FieldItem("Version", str(ip.version)),
                    FieldItem("IHL", f"{int(ip.ihl) * 4} bytes"),
                    FieldItem("TTL", str(ip.ttl)),
                    FieldItem("Protocol", f"{protocol} ({ip_proto})"),
                    FieldItem("Source IP", ip.src),
                    FieldItem("Destination IP", ip.dst),
                ],
            )
        )

        if ICMP in packet:
            icmp = packet[ICMP]
            protocol = "ICMP"
            info = f"ICMP type={icmp.type} code={icmp.code}"
            layers.append(
                LayerItem(
                    "ICMP",
                    [
                        FieldItem("Type", str(icmp.type)),
                        FieldItem("Code", str(icmp.code)),
                        FieldItem("Checksum", f"0x{int(icmp.chksum or 0):04x}"),
                    ],
                )
            )
        elif TCP in packet:
            protocol, info = _parse_tcp(packet, layers)
        elif UDP in packet:
            protocol, info = _parse_udp(packet, layers)
        elif ip_proto == 89:
            protocol = "OSPF"
            ospf_layer, ospf_info = _parse_ospf_payload(bytes(ip.payload))
            info = ospf_info
            layers.append(ospf_layer)

    return _record(no, packet, src, dst, protocol, info, layers, raw_bytes)


def _parse_tcp(packet: Packet, layers: list[LayerItem]) -> tuple[str, str]:
    tcp = packet[TCP]
    flags = str(tcp.flags)
    layers.append(
        LayerItem(
            "TCP",
            [
                FieldItem("Source Port", str(tcp.sport)),
                FieldItem("Destination Port", str(tcp.dport)),
                FieldItem("Sequence Number", str(tcp.seq)),
                FieldItem("Acknowledgment Number", str(tcp.ack)),
                FieldItem("Flags", flags),
                FieldItem("Window", str(tcp.window)),
            ],
        )
    )

    payload = bytes(tcp.payload)
    if payload and _looks_like_http(payload, int(tcp.sport), int(tcp.dport)):
        http_layer, http_info = _parse_http(payload)
        layers.append(http_layer)
        return "HTTP", http_info

    return "TCP", f"TCP {tcp.sport} -> {tcp.dport} Flags={flags}"


def _parse_udp(packet: Packet, layers: list[LayerItem]) -> tuple[str, str]:
    udp = packet[UDP]
    layers.append(
        LayerItem(
            "UDP",
            [
                FieldItem("Source Port", str(udp.sport)),
                FieldItem("Destination Port", str(udp.dport)),
                FieldItem("Length", str(udp.len)),
                FieldItem("Checksum", f"0x{int(udp.chksum or 0):04x}"),
            ],
        )
    )

    ports = {int(udp.sport), int(udp.dport)}
    if DNS in packet or 53 in ports:
        dns_layer, dns_info = _parse_dns(packet)
        layers.append(dns_layer)
        return "DNS", dns_info
    if DHCP in packet or BOOTP in packet or ports & {67, 68}:
        dhcp_layer, dhcp_info = _parse_dhcp(packet)
        layers.append(dhcp_layer)
        return "DHCP", dhcp_info
    if 520 in ports:
        rip_layer, rip_info = _parse_rip_payload(bytes(udp.payload))
        layers.append(rip_layer)
        return "RIP", rip_info

    return "UDP", f"UDP {udp.sport} -> {udp.dport} Len={udp.len}"


def _parse_dns(packet: Packet) -> tuple[LayerItem, str]:
    if DNS not in packet:
        return LayerItem("DNS", [FieldItem("Payload", "UDP/53 DNS payload")]), "DNS payload"

    dns = packet[DNS]
    question = dns.qd[0] if int(dns.qdcount or 0) > 0 and dns.qd is not None else None
    answer = dns.an[0] if int(dns.ancount or 0) > 0 and dns.an is not None else None
    fields = [
        FieldItem("Transaction ID", f"0x{int(dns.id):04x}"),
        FieldItem("Query/Response", "Response" if int(dns.qr) else "Query"),
        FieldItem("Rcode", str(dns.rcode)),
        FieldItem("Questions", str(dns.qdcount)),
        FieldItem("Answers", str(dns.ancount)),
    ]
    info = "DNS"
    if question is not None:
        qname = _decode_dns_name(question.qname)
        fields.append(FieldItem("Query Name", qname))
        fields.append(FieldItem("Query Type", str(question.qtype)))
        info = f"DNS query {qname}"
    if answer is not None:
        fields.append(FieldItem("Answer", str(answer.rdata)))
    return LayerItem("DNS", fields), info


def _parse_dhcp(packet: Packet) -> tuple[LayerItem, str]:
    fields: list[FieldItem] = []
    if BOOTP in packet:
        bootp = packet[BOOTP]
        fields.extend(
            [
                FieldItem("Operation", str(bootp.op)),
                FieldItem("XID", f"0x{int(bootp.xid):08x}"),
                FieldItem("Client MAC", _bootp_mac(bootp.chaddr)),
                FieldItem("Your IP", bootp.yiaddr),
            ]
        )

    message_type = "Unknown"
    options: list[FieldItem] = []
    if DHCP in packet:
        for option in packet[DHCP].options:
            if option == "end":
                continue
            if isinstance(option, tuple):
                name, value = option[0], option[1]
                if name == "message-type":
                    message_type = _dhcp_message_type(value)
                options.append(FieldItem(str(name), _format_option_value(value)))
    fields.append(FieldItem("Message Type", message_type))
    if options:
        fields.append(FieldItem("Options", f"{len(options)} option(s)", children=options))
    return LayerItem("DHCP", fields), f"DHCP {message_type}"


def _parse_rip_payload(payload: bytes) -> tuple[LayerItem, str]:
    if len(payload) < 4:
        return LayerItem("RIP", [FieldItem("Payload", payload.hex())]), "RIP short payload"

    command = payload[0]
    version = payload[1]
    fields = [
        FieldItem("Command", f"{command} ({'Response' if command == 2 else 'Request' if command == 1 else 'Unknown'})"),
        FieldItem("Version", str(version)),
    ]
    offset = 4
    entry_no = 1
    while offset + 20 <= len(payload):
        entry = payload[offset : offset + 20]
        afi = int.from_bytes(entry[0:2], "big")
        route_tag = int.from_bytes(entry[2:4], "big")
        address = str(IPv4Address(entry[4:8]))
        mask = str(IPv4Address(entry[8:12]))
        next_hop = str(IPv4Address(entry[12:16]))
        metric = int.from_bytes(entry[16:20], "big")
        fields.append(
            FieldItem(
                f"Route Entry {entry_no}",
                address,
                children=[
                    FieldItem("Address Family", str(afi)),
                    FieldItem("Route Tag", str(route_tag)),
                    FieldItem("IP Address", address),
                    FieldItem("Subnet Mask", mask),
                    FieldItem("Next Hop", next_hop),
                    FieldItem("Metric", str(metric)),
                ],
            )
        )
        offset += 20
        entry_no += 1
    return LayerItem("RIP", fields), f"RIP Response {entry_no - 1} route(s)"


def _parse_ospf_payload(payload: bytes) -> tuple[LayerItem, str]:
    if len(payload) < 16:
        return LayerItem("OSPF", [FieldItem("Payload", payload.hex())]), "OSPF short payload"

    version = payload[0]
    pkt_type = payload[1]
    pkt_len = int.from_bytes(payload[2:4], "big")
    router_id = str(IPv4Address(payload[4:8]))
    area_id = str(IPv4Address(payload[8:12]))
    checksum = int.from_bytes(payload[12:14], "big")
    auth_type = int.from_bytes(payload[14:16], "big")
    fields = [
        FieldItem("Version", str(version)),
        FieldItem("Type", f"{pkt_type} ({'Hello' if pkt_type == 1 else 'Other'})"),
        FieldItem("Packet Length", str(pkt_len)),
        FieldItem("Router ID", router_id),
        FieldItem("Area ID", area_id),
        FieldItem("Checksum", f"0x{checksum:04x}"),
        FieldItem("Auth Type", str(auth_type)),
    ]
    return LayerItem("OSPF", fields), f"OSPF Hello router {router_id}"


def _parse_http(payload: bytes) -> tuple[LayerItem, str]:
    text = payload.decode("iso-8859-1", errors="replace")
    lines = text.splitlines()
    first_line = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()

    fields = [FieldItem("Start Line", first_line)]
    info = first_line or "HTTP payload"
    parts = first_line.split()
    if first_line.startswith("HTTP/"):
        status = parts[1] if len(parts) > 1 else ""
        fields.append(FieldItem("Status", status))
        info = f"HTTP {status}".strip()
    elif len(parts) >= 2:
        fields.append(FieldItem("Method", parts[0]))
        fields.append(FieldItem("Path", parts[1]))
        info = f"HTTP {parts[0]} {parts[1]}"
    if "host" in headers:
        fields.append(FieldItem("Host", headers["host"]))
    if "content-type" in headers:
        fields.append(FieldItem("Content-Type", headers["content-type"]))
    return LayerItem("HTTP", fields), info


def _looks_like_http(payload: bytes, sport: int, dport: int) -> bool:
    if sport not in {80, 8080} and dport not in {80, 8080}:
        return False
    prefixes = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"HTTP/")
    return payload.startswith(prefixes)


def _record(
    no: int,
    packet: Packet,
    src: str,
    dst: str,
    protocol: str,
    info: str,
    layers: list[LayerItem],
    raw_bytes: bytes,
) -> PacketRecord:
    return PacketRecord(
        no=no,
        time=_packet_time(packet),
        src=src,
        dst=dst,
        protocol=protocol,
        length=len(raw_bytes),
        info=info,
        layers=layers,
        raw_bytes=raw_bytes,
    )


def _packet_bytes(packet: Packet) -> bytes:
    try:
        return bytes(packet)
    except Exception:
        return b""


def _packet_time(packet: Packet) -> str:
    timestamp = float(getattr(packet, "time", 0) or 0)
    if timestamp <= 0:
        return datetime.now().strftime("%H:%M:%S.%f")[:-3]
    return datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")[:-3]


def _decode_dns_name(value: bytes | str) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").rstrip(".")
    return str(value).rstrip(".")


def _bootp_mac(raw_mac: bytes) -> str:
    usable = bytes(raw_mac[:6])
    return ":".join(f"{byte:02x}" for byte in usable)


def _dhcp_message_type(value: object) -> str:
    if isinstance(value, int):
        name = DHCP_MESSAGE_TYPES.get(value, "Unknown")
        return f"{name} ({value})"
    text = str(value).strip()
    if text:
        return text[:1].upper() + text[1:]
    return "Unknown"


def _format_option_value(value: object) -> str:
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex()
    return str(value)
