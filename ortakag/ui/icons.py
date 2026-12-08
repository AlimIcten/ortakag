"""Dinamik Qt6 durum ve sistem tepsisi ikonları."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap


STATUS_COLORS = {
    "online": QColor("#22c55e"),        # Yeşil - İnternet bağlı
    "portal": QColor("#f59e0b"),        # Amber - Captive portal girişi gerekli
    "checking": QColor("#3b82f6"),      # Mavi - Kontrol ediliyor
    "limited": QColor("#ef4444"),       # Kırmızı - Sınırlı / DNS hatası
    "offline": QColor("#64748b"),       # Gri - Bağlantı yok
}


def make_status_icon(state: str = "checking", size: int = 64) -> QIcon:
    """Sistem tepsisi ve pencere başlığı için net vektörel Wi-Fi durum ikonu üretir."""
    color = STATUS_COLORS.get(state, STATUS_COLORS["checking"])
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)

    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    # Arka plan yumuşak daire
    margin = size * 0.06
    bg_rect = QRectF(margin, margin, size - 2 * margin, size - 2 * margin)
    bg_color = QColor("#1e293b")
    bg_color.setAlpha(235)
    painter.setBrush(bg_color)
    painter.setPen(QPen(color, max(2.0, size * 0.06)))
    painter.drawEllipse(bg_rect)

    # Wi-Fi yayları
    arc_pen = QPen(color, max(2.0, size * 0.075), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
    painter.setPen(arc_pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)

    cx = size / 2.0
    cy = size * 0.68
    for radius_ratio in (0.19, 0.31, 0.43):
        r = size * radius_ratio
        rect = QRectF(cx - r, cy - r, 2 * r, 2 * r)
        # Qt açıları 1/16 derece cinsinden; 45..135 derece üst yay
        painter.drawArc(rect, 45 * 16, 90 * 16)

    # Alt merkez nokta
    dot_r = size * 0.06
    painter.setBrush(color)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawEllipse(QPointF(cx, cy), dot_r, dot_r)

    # Portal durumunda sağ üstte küçük ünlem rozeti
    if state == "portal":
        badge_r = size * 0.16
        bx = size * 0.78
        by = size * 0.24
        painter.setBrush(QColor("#f59e0b"))
        painter.setPen(QPen(QColor("#0f172a"), max(1.0, size * 0.03)))
        painter.drawEllipse(QPointF(bx, by), badge_r, badge_r)

        painter.setPen(QPen(QColor("#0f172a"), max(1.5, size * 0.045), Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        painter.drawLine(QPointF(bx, by - badge_r * 0.45), QPointF(bx, by + badge_r * 0.1))
        painter.drawPoint(QPointF(bx, by + badge_r * 0.45))

    painter.end()
    return QIcon(pixmap)
