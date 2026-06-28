from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class FieldItem:
    name: str
    value: str
    offset: int | None = None
    length: int | None = None
    children: list["FieldItem"] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "value": self.value,
            "offset": self.offset,
            "length": self.length,
            "children": [child.to_dict() for child in self.children],
        }


@dataclass(slots=True)
class LayerItem:
    name: str
    fields: list[FieldItem] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "fields": [field.to_dict() for field in self.fields]}


@dataclass(slots=True)
class PacketRecord:
    no: int
    time: str
    src: str
    dst: str
    protocol: str
    length: int
    info: str
    layers: list[LayerItem]
    raw_bytes: bytes

    @property
    def raw_hex(self) -> str:
        return self.raw_bytes.hex()

    def to_dict(self) -> dict:
        return {
            "no": self.no,
            "time": self.time,
            "src": self.src,
            "dst": self.dst,
            "protocol": self.protocol,
            "length": self.length,
            "info": self.info,
            "layers": [layer.to_dict() for layer in self.layers],
            "raw_hex": self.raw_hex,
        }

