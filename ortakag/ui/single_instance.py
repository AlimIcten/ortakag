"""Tek-örnek (Single-Instance) uygulama koruması (Qt6 QLocalServer / QLocalSocket).

Uygulama zaten çalışırken ikinci kez başlatıldığında yeni bir sistem tepsisi
simgesi ve proxy açmak yerine mevcut örneğe komut ('show' veya 'open-portal')
gönderir.
"""

from __future__ import annotations

import os
from typing import Callable

from PySide6.QtCore import QObject
from PySide6.QtNetwork import QLocalServer, QLocalSocket


def default_instance_server_name() -> str:
    """Kullanıcıya özel yerel soket adı döner."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return f"ortakag-single-instance-{uid}"


class SingleInstanceGuard(QObject):
    """Tek-örnek soket dinleyici ve istemci yardımcısı."""

    def __init__(
        self,
        server_name: str | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.server_name = server_name or default_instance_server_name()
        self._server: QLocalServer | None = None
        self._on_command: Callable[[str], None] | None = None

    def try_notify_existing(self, command: str = "show", timeout_ms: int = 500) -> bool:
        """Çalışan bir örnek varsa komutu iletir ve True döner; yoksa False döner."""
        sock = QLocalSocket()
        sock.connectToServer(self.server_name)
        if not sock.waitForConnected(timeout_ms):
            return False

        payload = (command.strip() + "\n").encode("utf-8")
        sock.write(payload)
        sock.flush()
        sock.waitForBytesWritten(timeout_ms)
        sock.disconnectFromServer()
        return True

    def start_listening(self, on_command: Callable[[str], None]) -> bool:
        """Yeni bağlantıları dinlemeye başlar (önceki çökmeden kalan soketi temizler)."""
        self._on_command = on_command
        QLocalServer.removeServer(self.server_name)

        server = QLocalServer(self)
        server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        if not server.listen(self.server_name):
            return False

        server.newConnection.connect(self._handle_new_connection)
        self._server = server
        return True

    def _handle_new_connection(self) -> None:
        if self._server is None:
            return
        while self._server.hasPendingConnections():
            client = self._server.nextPendingConnection()
            if client is None:
                continue
            client.readyRead.connect(lambda c=client: self._read_client(c))
            client.disconnected.connect(client.deleteLater)
            if client.bytesAvailable() > 0:
                self._read_client(client)

    def _read_client(self, client: QLocalSocket) -> None:
        raw = bytes(client.readAll()).decode("utf-8", errors="ignore")
        for line in raw.splitlines():
            cmd = line.strip()
            if cmd and self._on_command is not None:
                self._on_command(cmd)

    def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server = None
        QLocalServer.removeServer(self.server_name)
