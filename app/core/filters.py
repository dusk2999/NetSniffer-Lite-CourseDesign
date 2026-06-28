from __future__ import annotations

from app.core.models import FieldItem, PacketRecord


def filter_records(records: list[PacketRecord], protocol: str = "All", keyword: str = "") -> list[PacketRecord]:
    selected_protocol = (protocol or "All").strip().upper()
    needle = (keyword or "").strip().lower()

    result: list[PacketRecord] = []
    for record in records:
        if selected_protocol != "ALL" and selected_protocol not in _record_protocol_names(record):
            continue
        if needle and needle not in _record_text(record).lower():
            continue
        result.append(record)
    return result


def _record_protocol_names(record: PacketRecord) -> set[str]:
    names = {record.protocol.upper()}
    for layer in record.layers:
        names.add(layer.name.upper())
    return names


def _record_text(record: PacketRecord) -> str:
    chunks = [record.src, record.dst, record.protocol, record.info, str(record.length)]
    for layer in record.layers:
        chunks.append(layer.name)
        for field in layer.fields:
            _collect_field_text(field, chunks)
    return " ".join(chunks)


def _collect_field_text(field: FieldItem, chunks: list[str]) -> None:
    chunks.append(field.name)
    chunks.append(field.value)
    for child in field.children:
        _collect_field_text(child, chunks)
