from __future__ import annotations


def format_hex_ascii(raw_bytes: bytes, width: int = 16) -> str:
    lines: list[str] = []
    for offset in range(0, len(raw_bytes), width):
        chunk = raw_bytes[offset : offset + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
        lines.append(f"{offset:04x}  {hex_part:<{width * 3}} {ascii_part}")
    return "\n".join(lines)

