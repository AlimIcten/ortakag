"""Tek-örnek (SingleInstanceGuard) koruması birim testleri."""

from __future__ import annotations

import os
import unittest
import uuid

try:
    from PySide6.QtCore import QCoreApplication
    from ortakag.ui.single_instance import SingleInstanceGuard

    PYSIDE6_AVAILABLE = True
except ImportError:
    PYSIDE6_AVAILABLE = False


@unittest.skipUnless(PYSIDE6_AVAILABLE, "PySide6 kurulu değil")
class TestSingleInstance(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls._app = QCoreApplication.instance() or QCoreApplication([])

    def test_second_instance_notifies_first_instance(self) -> None:
        server_name = f"ortakag-test-{uuid.uuid4().hex}"
        received: list[str] = []

        first = SingleInstanceGuard(server_name=server_name)
        second = SingleInstanceGuard(server_name=server_name)

        # Henüz dinleyen yokken False dönmeli
        self.assertFalse(first.try_notify_existing("show", timeout_ms=100))
        self.assertTrue(first.start_listening(received.append))
        try:
            self.assertTrue(second.try_notify_existing("show", timeout_ms=500))
            self.assertTrue(second.try_notify_existing("open-portal", timeout_ms=500))

            # Qt olay döngüsünü kısa süre işleyerek gelen komutları al
            for _ in range(20):
                self._app.processEvents()
                if len(received) >= 2:
                    break

            self.assertEqual(received, ["show", "open-portal"])
        finally:
            first.stop()

        # Durdurulduktan sonra tekrar False dönmeli
        self.assertFalse(second.try_notify_existing("show", timeout_ms=100))


if __name__ == "__main__":
    unittest.main()
