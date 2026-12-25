# -*- coding: utf-8 -*-
"""Local phishing-blocklist check dialog for Aegis."""
from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QDialog, QDialogButtonBox, QLabel, QVBoxLayout,
)


class PhishingCheckDialog(QDialog):
    """Show an honest result of the local hostname blocklist check."""

    def __init__(self, result, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Aegis Site Check")
        self.setFixedWidth(560)
        layout = QVBoxLayout(self)

        valid = bool(result.get("valid"))
        listed = bool(result.get("listed"))
        if not valid:
            title = "No website to check"
            status = "Invalid or local Aegis page"
            detail = "Open an HTTP or HTTPS website first."
        elif listed:
            title = "Phishing blocklist match"
            status = "Blocked by local blocklist"
            detail = (
                "Aegis blocked this hostname because it appears in the local "
                "malicious/phishing blocklist."
            )
        else:
            title = "No local blocklist match"
            status = "Not listed"
            detail = (
                "This does not mean the website is safe. Aegis only checked "
                "its local blocklist."
            )

        heading = QLabel(title)
        heading.setTextFormat(Qt.TextFormat.PlainText)
        heading.setStyleSheet("font-size:18px; font-weight:600;")
        layout.addWidget(heading)

        for text in (
            "URL: " + str(result.get("url", "")),
            "Hostname: " + str(result.get("host", "")),
            "Status: " + status,
        ):
            label = QLabel(text)
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setWordWrap(True)
            layout.addWidget(label)

        detail_label = QLabel(detail)
        detail_label.setTextFormat(Qt.TextFormat.PlainText)
        detail_label.setWordWrap(True)
        layout.addWidget(detail_label)

        note = QLabel(
            "Local blocklist check only. Page content and reputation are not analyzed."
        )
        note.setTextFormat(Qt.TextFormat.PlainText)
        note.setWordWrap(True)
        layout.addWidget(note)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
