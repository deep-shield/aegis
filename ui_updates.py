# -*- coding: utf-8 -*-
"""Updates dialog for Aegis."""
from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QPushButton, QVBoxLayout


class UpdateDialog(QDialog):
    def __init__(self, result, parent=None, url_opener=None):
        super().__init__(parent)
        self._url_opener = url_opener
        self.setWindowTitle("Aegis Updates")
        self.setFixedWidth(540)
        layout = QVBoxLayout(self)

        error = str(result.get("error", ""))
        latest = result.get("latest") or {}
        if error:
            title = "Update check failed"
            message = error
        elif result.get("update_available") and latest:
            title = "Update available"
            message = "Aegis %s is available. Current version: %s." % (
                latest.get("tag", "unknown"), result.get("current", "unknown")
            )
        elif latest:
            title = "Aegis is up to date"
            message = "Current version: %s. Newest checked release: %s." % (
                result.get("current", "unknown"), latest.get("tag", "unknown")
            )
        else:
            title = "No releases found"
            message = "GitHub returned no suitable Aegis releases."

        heading = QLabel(title)
        heading.setTextFormat(Qt.TextFormat.PlainText)
        heading.setStyleSheet("font-size:18px; font-weight:600;")
        layout.addWidget(heading)
        detail = QLabel(message)
        detail.setTextFormat(Qt.TextFormat.PlainText)
        detail.setWordWrap(True)
        layout.addWidget(detail)

        assets = [asset.get("name", "") for asset in latest.get("assets", [])]
        assets = [name for name in assets if name]
        if assets:
            asset_label = QLabel("Assets: " + ", ".join(assets))
            asset_label.setTextFormat(Qt.TextFormat.PlainText)
            asset_label.setWordWrap(True)
            layout.addWidget(asset_label)

        note = QLabel(
            "Updates are never installed automatically. Download only from the release page "
            "and verify the asset against an independently obtained SHA-256 digest before use."
        )
        note.setTextFormat(Qt.TextFormat.PlainText)
        note.setWordWrap(True)
        layout.addWidget(note)

        self.open_button = QPushButton("Open release page in Aegis")
        release_url = str(latest.get("url", ""))
        self.open_button.setEnabled(bool(
            release_url and self._url_opener and QUrl(release_url).scheme() == "https"
        ))
        self.open_button.clicked.connect(lambda: self._open_release(release_url))
        layout.addWidget(self.open_button)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _open_release(self, url):
        if url and self._url_opener and QUrl(url).scheme() == "https":
            self._url_opener(url)
            self.accept()
