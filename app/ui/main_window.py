from __future__ import annotations

from collections import Counter
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QColor
from PySide6.QtWidgets import (
    QFileDialog,
    QGroupBox,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QToolBar,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
    QComboBox,
)

from app.core.capture import CaptureWorker, list_interface_options
from app.core.exporter import export_csv, export_json
from app.core.filters import filter_records
from app.core.hexdump import format_hex_ascii
from app.core.models import FieldItem, PacketRecord
from app.core.pcap_loader import load_pcap_records
from app.samples.generate_samples import ensure_demo_pcap


PROTOCOLS = ["All", "ARP", "IP", "ICMP", "TCP", "UDP", "DNS", "DHCP", "HTTP", "RIP", "OSPF"]
PROTOCOL_COLORS = {
    "ARP": "#f59e0b",
    "IP": "#60a5fa",
    "ICMP": "#facc15",
    "TCP": "#38bdf8",
    "UDP": "#c084fc",
    "DNS": "#22c55e",
    "DHCP": "#f472b6",
    "HTTP": "#2dd4bf",
    "RIP": "#94a3b8",
    "OSPF": "#7dd3fc",
    "Raw": "#ef4444",
}


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("NetSniffer Lite")
        self.resize(1280, 780)
        self.records: list[PacketRecord] = []
        self.visible_records: list[PacketRecord] = []
        self.current_protocol = "All"
        self.capture_worker: CaptureWorker | None = None

        self._build_toolbar()
        self._build_layout()
        self._load_style()
        self._populate_interfaces()
        self.statusBar().showMessage("仅用于本人或已授权网络环境；未安装 Npcap 或权限不足时可使用内置样例演示。")

    def _build_toolbar(self) -> None:
        toolbar = QToolBar("Capture")
        toolbar.setMovable(False)
        self.addToolBar(Qt.ToolBarArea.TopToolBarArea, toolbar)

        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(240)
        toolbar.addWidget(QLabel("网卡"))
        toolbar.addWidget(self.interface_combo)

        self.start_button = QPushButton("开始")
        self.start_button.setObjectName("startButton")
        self.start_button.clicked.connect(self.start_capture)
        toolbar.addWidget(self.start_button)

        self.stop_button = QPushButton("停止")
        self.stop_button.setObjectName("stopButton")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_capture)
        toolbar.addWidget(self.stop_button)

        open_action = QAction("打开PCAP", self)
        open_action.triggered.connect(self.open_pcap)
        toolbar.addAction(open_action)

        sample_action = QAction("加载样例", self)
        sample_action.triggered.connect(self.load_demo)
        toolbar.addAction(sample_action)

        export_csv_action = QAction("导出CSV", self)
        export_csv_action.triggered.connect(self.export_visible_csv)
        toolbar.addAction(export_csv_action)

        export_json_action = QAction("导出JSON", self)
        export_json_action.triggered.connect(self.export_visible_json)
        toolbar.addAction(export_json_action)

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("搜索 IP、端口、GET、Host...")
        self.search_box.textChanged.connect(self.apply_filters)
        toolbar.addWidget(self.search_box)

    def _build_layout(self) -> None:
        root = QSplitter(Qt.Orientation.Horizontal)
        root.addWidget(self._build_protocol_sidebar())

        center = QSplitter(Qt.Orientation.Vertical)
        self.packet_table = QTableWidget(0, 7)
        self.packet_table.setHorizontalHeaderLabels(["No", "Time", "Source", "Destination", "Protocol", "Length", "Info"])
        self.packet_table.verticalHeader().setVisible(False)
        self.packet_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.packet_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.packet_table.itemSelectionChanged.connect(self.update_selection_detail)
        self.packet_table.horizontalHeader().setStretchLastSection(True)
        center.addWidget(self.packet_table)

        detail = QSplitter(Qt.Orientation.Horizontal)
        self.protocol_tree = QTreeWidget()
        self.protocol_tree.setHeaderLabels(["Field", "Value"])
        detail.addWidget(self.protocol_tree)
        self.hex_view = QPlainTextEdit()
        self.hex_view.setReadOnly(True)
        self.hex_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        detail.addWidget(self.hex_view)
        detail.setSizes([430, 560])
        center.addWidget(detail)
        center.setSizes([430, 300])
        root.addWidget(center)

        root.addWidget(self._build_stats_panel())
        root.setSizes([125, 950, 230])
        self.setCentralWidget(root)

    def _build_protocol_sidebar(self) -> QWidget:
        sidebar = QWidget()
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.addWidget(QLabel("协议筛选"))
        self.protocol_buttons: dict[str, QPushButton] = {}
        for protocol in PROTOCOLS:
            button = QPushButton(protocol)
            button.setCheckable(True)
            button.clicked.connect(lambda _checked=False, name=protocol: self.select_protocol(name))
            self.protocol_buttons[protocol] = button
            layout.addWidget(button)
        self.protocol_buttons["All"].setChecked(True)
        layout.addStretch(1)
        return sidebar

    def _build_stats_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(8, 8, 8, 8)

        summary = QGroupBox("统计")
        summary_layout = QVBoxLayout(summary)
        self.total_packets_label = QLabel("总包数：0")
        self.total_bytes_label = QLabel("总字节数：0")
        self.protocol_stats_label = QLabel("协议分布：-")
        self.protocol_stats_label.setWordWrap(True)
        summary_layout.addWidget(self.total_packets_label)
        summary_layout.addWidget(self.total_bytes_label)
        summary_layout.addWidget(self.protocol_stats_label)
        layout.addWidget(summary)

        current = QGroupBox("当前包")
        current_layout = QVBoxLayout(current)
        self.current_packet_label = QLabel("未选择")
        self.current_packet_label.setWordWrap(True)
        current_layout.addWidget(self.current_packet_label)
        layout.addWidget(current)

        tip = QGroupBox("保存")
        tip_layout = QVBoxLayout(tip)
        self.export_tip_label = QLabel("CSV 导出列表摘要；JSON 导出完整协议树和 raw_hex。")
        self.export_tip_label.setWordWrap(True)
        tip_layout.addWidget(self.export_tip_label)
        layout.addWidget(tip)
        layout.addStretch(1)
        return panel

    def _load_style(self) -> None:
        style_path = Path(__file__).with_name("style.qss")
        if style_path.exists():
            self.setStyleSheet(style_path.read_text(encoding="utf-8"))

    def _populate_interfaces(self) -> None:
        interfaces = list_interface_options()
        self.interface_combo.clear()
        if interfaces:
            for interface in interfaces:
                self.interface_combo.addItem(interface.display_name, interface.capture_name)
        else:
            self.interface_combo.addItem("未发现可用网卡", None)

    def select_protocol(self, protocol: str) -> None:
        self.current_protocol = protocol
        for name, button in self.protocol_buttons.items():
            button.setChecked(name == protocol)
        self.apply_filters()

    def add_records(self, records: list[PacketRecord]) -> None:
        self.records.extend(records)
        self.apply_filters()

    def apply_filters(self) -> None:
        self.visible_records = filter_records(self.records, self.current_protocol, self.search_box.text())
        self._refresh_table()
        self._refresh_stats()

    def _refresh_table(self) -> None:
        self.packet_table.setRowCount(0)
        for record in self.visible_records:
            row = self.packet_table.rowCount()
            self.packet_table.insertRow(row)
            values = [record.no, record.time, record.src, record.dst, record.protocol, record.length, record.info]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 4:
                    color = QColor(PROTOCOL_COLORS.get(record.protocol, "#cbd5e1"))
                    item.setForeground(color)
                    item.setData(Qt.ItemDataRole.UserRole, record)
                elif column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, record)
                self.packet_table.setItem(row, column, item)
        self.packet_table.resizeColumnsToContents()
        self.packet_table.horizontalHeader().setStretchLastSection(True)

    def _refresh_stats(self) -> None:
        total_bytes = sum(record.length for record in self.visible_records)
        counts = Counter(record.protocol for record in self.visible_records)
        distribution = "，".join(f"{name} {count}" for name, count in counts.most_common()) or "-"
        self.total_packets_label.setText(f"总包数：{len(self.visible_records)}")
        self.total_bytes_label.setText(f"总字节数：{total_bytes}")
        self.protocol_stats_label.setText(f"协议分布：{distribution}")
        self.statusBar().showMessage(f"当前显示 {len(self.visible_records)} / {len(self.records)} 个报文；仅用于本人或已授权网络环境。")

    def update_selection_detail(self) -> None:
        selected = self.packet_table.selectedItems()
        if not selected:
            return
        row = selected[0].row()
        item = self.packet_table.item(row, 0)
        record = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(record, PacketRecord):
            return
        self._show_record(record)

    def _show_record(self, record: PacketRecord) -> None:
        self.protocol_tree.clear()
        for layer in record.layers:
            layer_item = QTreeWidgetItem([layer.name, ""])
            self.protocol_tree.addTopLevelItem(layer_item)
            for field in layer.fields:
                self._add_field_item(layer_item, field)
            layer_item.setExpanded(True)
        self.protocol_tree.resizeColumnToContents(0)
        self.hex_view.setPlainText(format_hex_ascii(record.raw_bytes))
        self.current_packet_label.setText(
            f"#{record.no} {record.protocol}\n{record.src} -> {record.dst}\n{record.info}\n{record.length} bytes"
        )

    def _add_field_item(self, parent: QTreeWidgetItem, field: FieldItem) -> None:
        item = QTreeWidgetItem([field.name, field.value])
        parent.addChild(item)
        for child in field.children:
            self._add_field_item(item, child)

    def load_demo(self) -> None:
        path = ensure_demo_pcap()
        self._load_pcap_path(path)

    def open_pcap(self) -> None:
        path, _filter = QFileDialog.getOpenFileName(self, "打开 PCAP", "", "PCAP Files (*.pcap *.pcapng);;All Files (*)")
        if path:
            self._load_pcap_path(Path(path))

    def _load_pcap_path(self, path: Path) -> None:
        try:
            self.records = load_pcap_records(path, max_packets=1000)
            self.apply_filters()
            self.statusBar().showMessage(f"已加载 {path.name}，共 {len(self.records)} 个报文。")
            if self.visible_records:
                self.packet_table.selectRow(0)
        except Exception as exc:
            QMessageBox.warning(self, "打开失败", f"无法读取 PCAP 文件：\n{exc}")

    def export_visible_csv(self) -> None:
        if not self._ensure_exportable():
            return
        path, _filter = QFileDialog.getSaveFileName(self, "导出 CSV", "netsniffer_packets.csv", "CSV Files (*.csv)")
        if path:
            export_csv(self.visible_records, path)
            self.statusBar().showMessage(f"已导出 CSV：{path}")

    def export_visible_json(self) -> None:
        if not self._ensure_exportable():
            return
        path, _filter = QFileDialog.getSaveFileName(self, "导出 JSON", "netsniffer_packets.json", "JSON Files (*.json)")
        if path:
            export_json(self.visible_records, path)
            self.statusBar().showMessage(f"已导出 JSON：{path}")

    def _ensure_exportable(self) -> bool:
        if self.visible_records:
            return True
        QMessageBox.information(self, "没有报文", "当前列表没有可导出的报文。")
        return False

    def start_capture(self) -> None:
        interface = self.interface_combo.currentData()
        interface_label = self.interface_combo.currentText()
        if not isinstance(interface, str) or not interface:
            QMessageBox.warning(self, "无法抓包", "未发现可用网卡。请安装 Npcap，或使用内置样例完成演示。")
            return
        self.records = []
        self.apply_filters()
        self.capture_worker = CaptureWorker(interface)
        self.capture_worker.packet_captured.connect(self._append_live_record)
        self.capture_worker.error_occurred.connect(self._show_capture_error)
        self.capture_worker.capture_stopped.connect(self._capture_stopped)
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.statusBar().showMessage(f"正在抓包：{interface_label}")
        self.capture_worker.start()

    def stop_capture(self) -> None:
        if self.capture_worker is not None:
            self.capture_worker.stop()
        self.stop_button.setEnabled(False)

    def _append_live_record(self, record: PacketRecord) -> None:
        self.records.append(record)
        self.apply_filters()

    def _show_capture_error(self, message: str) -> None:
        QMessageBox.warning(self, "抓包失败", f"{message}\n\nWindows 实时抓包需要安装 Npcap，并以足够权限运行。")

    def _capture_stopped(self) -> None:
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.statusBar().showMessage(f"抓包已停止，共 {len(self.records)} 个报文。")

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API name.
        if self.capture_worker is not None and self.capture_worker.isRunning():
            self.capture_worker.stop()
            self.capture_worker.wait(1500)
        super().closeEvent(event)
