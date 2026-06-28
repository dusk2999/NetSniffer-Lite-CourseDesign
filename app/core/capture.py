from __future__ import annotations

from dataclasses import dataclass

from scapy.arch import get_if_list
from scapy.sendrecv import AsyncSniffer

from app.core.parser import parse_packet

try:
    from scapy.arch.windows import get_windows_if_list
except Exception:  # pragma: no cover - only available on Windows builds with Scapy support.
    get_windows_if_list = None

try:
    from PySide6.QtCore import QThread, Signal
except ImportError:  # pragma: no cover - PySide6 is expected in the app runtime.
    QThread = object  # type: ignore[assignment]

    class Signal:  # type: ignore[no-redef]
        def __init__(self, *args, **kwargs):
            pass


@dataclass(slots=True, frozen=True)
class InterfaceOption:
    capture_name: str
    display_name: str


def list_interfaces() -> list[str]:
    return [option.capture_name for option in list_interface_options()]


def list_interface_options() -> list[InterfaceOption]:
    try:
        capture_names = list(get_if_list())
    except Exception:
        return []

    display_names = _windows_interface_labels()
    return [
        InterfaceOption(
            capture_name=capture_name,
            display_name=display_names.get(_normalize_capture_name(capture_name), capture_name),
        )
        for capture_name in capture_names
    ]


def _windows_interface_labels() -> dict[str, str]:
    if get_windows_if_list is None:
        return {}

    try:
        interfaces = get_windows_if_list()
    except Exception:
        return {}

    labels: dict[str, str] = {}
    for interface in interfaces:
        capture_name = _capture_name_from_guid(interface.get("guid"))
        if not capture_name:
            continue
        display_name = _friendly_interface_label(interface)
        if display_name:
            labels[_normalize_capture_name(capture_name)] = display_name
    return labels


def _capture_name_from_guid(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    guid = value.strip().strip("{}").upper()
    if not guid:
        return None
    return rf"\Device\NPF_{{{guid}}}"


def _friendly_interface_label(interface: dict[str, object]) -> str:
    name = _string_value(interface.get("name"))
    description = _string_value(interface.get("description"))
    if name and description and name.casefold() != description.casefold():
        return f"{name} - {description}"
    return name or description


def _string_value(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _normalize_capture_name(value: str) -> str:
    return value.strip().upper()


class CaptureWorker(QThread):
    packet_captured = Signal(object)
    error_occurred = Signal(str)
    capture_stopped = Signal()

    def __init__(self, interface: str, bpf_filter: str = "") -> None:
        super().__init__()
        self.interface = interface
        self.bpf_filter = bpf_filter.strip()
        self._stopping = False
        self._counter = 0
        self._sniffer: AsyncSniffer | None = None

    def stop(self) -> None:
        self._stopping = True
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass

    def run(self) -> None:
        try:
            self._sniffer = AsyncSniffer(
                iface=self.interface or None,
                filter=self.bpf_filter or None,
                store=False,
                prn=self._handle_packet,
            )
            self._sniffer.start()
            while not self._stopping:
                self.msleep(100)
        except Exception as exc:
            self.error_occurred.emit(str(exc))
        finally:
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
            self.capture_stopped.emit()

    def _handle_packet(self, packet) -> None:
        if self._stopping:
            return
        self._counter += 1
        record = parse_packet(packet, self._counter)
        self.packet_captured.emit(record)
