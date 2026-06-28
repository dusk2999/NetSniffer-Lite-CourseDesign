from __future__ import annotations

from pathlib import Path

from scapy.utils import PcapReader

from app.core.models import PacketRecord
from app.core.parser import parse_packet


def load_pcap_records(path: str | Path, max_packets: int = 1000) -> list[PacketRecord]:
    records: list[PacketRecord] = []
    with PcapReader(str(path)) as reader:
        for index, packet in enumerate(reader, start=1):
            if index > max_packets:
                break
            records.append(parse_packet(packet, index))
    return records
