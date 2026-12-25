# -*- coding: utf-8 -*-
"""Shared premium Qt theme for Aegis windows and dialogs."""

AEGIS_STYLESHEET = """
QMainWindow, QDialog { background:#0f1115; }
QWidget { color:#d7dce2; font-family:"Segoe UI"; font-size:13px; }
QLabel { color:#c7ccd4; }
QPushButton {
    background:#202733; color:#e6e8eb; border:0; border-radius:8px;
    padding:6px 12px; font-size:13px;
}
QPushButton:hover { background:#2b3545; color:#ffffff; }
QPushButton:pressed { background:#151a22; }
QPushButton:disabled { background:#181c22; color:#687282; }
QLineEdit, QTextEdit, QComboBox, QListWidget {
    background:#181c22; color:#e6e8eb; border:1px solid #39414d;
    border-radius:8px; padding:6px; selection-background-color:#8ab4f8;
}
QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QListWidget:focus {
    border-color:#8ab4f8;
}
QLineEdit#addr {
    background:#181c22; border:1px solid #39414d; border-radius:12px;
    padding:7px 14px; font-size:13px;
}
QLineEdit#addr:focus { border-color:#8ab4f8; }
QTabWidget::pane { border:0; }
QTabBar::tab {
    background:#181c22; color:#9aa3af; border-top-left-radius:10px;
    border-top-right-radius:10px; padding:7px 14px; margin:3px 2px 0;
    font-size:12px;
}
QTabBar::tab:selected {
    background:#242a33; color:#ffffff; border-top:2px solid #8ab4f8;
}
QTabBar::tab:hover { color:#e6e8eb; background:#242a33; }
QCheckBox { color:#d7dce2; spacing:8px; }
QComboBox QAbstractItemView {
    background:#181c22; color:#e6e8eb; border:1px solid #39414d;
    selection-background-color:#2b3545;
}
QDialogButtonBox QPushButton { min-width:84px; }
"""


def apply_theme(app):
    """Apply the shared theme to a QApplication instance."""
    app.setStyleSheet(AEGIS_STYLESHEET)
