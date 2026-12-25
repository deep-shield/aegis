# -*- coding: utf-8 -*-
"""Download result dialog with an explicit no-auto-run warning."""
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QVBoxLayout


class DownloadResultDialog(QDialog):
    def __init__(self, result, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Aegis Download")
        self.setFixedWidth(600)
        layout = QVBoxLayout(self)

        error = str(result.get("error", ""))
        heading = QLabel("Download warning" if error else "Download complete")
        heading.setTextFormat(Qt.TextFormat.PlainText)
        heading.setStyleSheet("font-size:18px; font-weight:600;")
        layout.addWidget(heading)

        vt = result.get("vt") or {}
        vt_message = vt.get("message") or "VirusTotal check was not performed"
        for text in (
            "File: " + str(result.get("name", "unknown")),
            "Saved to: " + str(result.get("path", "unknown")),
            "SHA-256: " + str(result.get("sha256", "unavailable")),
            "VirusTotal: " + vt_message,
        ):
            label = QLabel(text)
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            layout.addWidget(label)

        if error:
            error_label = QLabel("Error: " + error)
            error_label.setTextFormat(Qt.TextFormat.PlainText)
            error_label.setWordWrap(True)
            layout.addWidget(error_label)

        note = QLabel(
            "The SHA-256 hash is sent to VirusTotal for lookup; the file itself is not "
            "uploaded. No detections is not a safety guarantee. Do not run unknown files."
        )
        note.setTextFormat(Qt.TextFormat.PlainText)
        note.setWordWrap(True)
        layout.addWidget(note)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
