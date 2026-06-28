from __future__ import annotations

import csv
import json
from pathlib import Path

from app.core.models import PacketRecord


def export_csv(records: list[PacketRecord], path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["No", "Time", "Source", "Destination", "Protocol", "Length", "Info"],
        )
        writer.writeheader()
        for record in records:
            writer.writerow(
                {
                    "No": record.no,
                    "Time": record.time,
                    "Source": record.src,
                    "Destination": record.dst,
                    "Protocol": record.protocol,
                    "Length": record.length,
                    "Info": record.info,
                }
            )
    return output


def export_json(records: list[PacketRecord], path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps([record.to_dict() for record in records], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return output

