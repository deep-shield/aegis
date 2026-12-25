# -*- coding: utf-8 -*-
"""Safe smoke test: load api.ipify.org through Aegis Tor flags."""
import os
import sys
import main
from PyQt6.QtCore import QUrl, QTimer
from PyQt6.QtWidgets import QApplication
from PyQt6.QtWebEngineCore import QWebEngineProfile


def main_test():
    strict = bool(os.environ.get("AEGIS_STRICT_TEST"))
    if strict:
        main.STRICT_SECURITY = True
        main.HTTPS_ONLY = True
        main.TOR_PROTECT = True
    if os.environ.get("AEGIS_FLAGS_OVERRIDE"):
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = os.environ["AEGIS_FLAGS_OVERRIDE"]
    else:
        main.choose_tor_port()
        main.configure_chromium_flags()
    if os.environ.get("AEGIS_DISABLE_GPU"):
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] += " --disable-gpu"

    tor = main.TorManager()
    if not tor.start() or not tor.wait_ready(90):
        print("TOR_START_FAILED", tor.error)
        tor.stop()
        return 2

    app = QApplication(sys.argv)
    profile = QWebEngineProfile()
    view = main.Tab(profile)
    page = view.wpage
    result = {"ok": False, "text": ""}

    def finish(text):
        if result["ok"]:
            return
        if text:
            result.update(ok=True, text=text)
            app.quit()
        else:
            QTimer.singleShot(500, poll)

    def poll():
        page.runJavaScript("window.__aegisResult || ''", finish)

    def evaluate():
        strict_js = "true" if strict else "false"
        js = (
            "(async () => {"
            "let media = 'not-tested';"
            "if (" + strict_js + " && navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {"
            "  try { await navigator.mediaDevices.getUserMedia({video:true, audio:true}); media = 'allowed'; }"
            "  catch (e) { media = 'denied:' + e.name; }"
            "}"
            "window.__aegisResult = JSON.stringify({"
            "ip: document.body.innerText, "
            "rtc: typeof RTCPeerConnection, "
            "webkit: typeof webkitRTCPeerConnection, "
            "geolocation: typeof navigator.geolocation, "
            "notification: typeof Notification, "
            "media: media});"
            "})();"
        )
        page.runJavaScript(js, lambda _ignored: QTimer.singleShot(500, poll))

    def loaded(ok):
        print("LOAD_FINISHED", ok)
        if not ok:
            app.quit()
        else:
            evaluate()

    view.loadFinished.connect(loaded)
    view.load(QUrl("https://api.ipify.org"))
    QTimer.singleShot(45000, app.quit)
    code = app.exec()
    tor.stop()
    print("IP_TEXT", result["text"].strip())
    if not result["ok"] or not result["text"].strip():
        return 3
    return code


if __name__ == "__main__":
    sys.exit(main_test())
