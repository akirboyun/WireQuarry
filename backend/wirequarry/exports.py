import csv
import io
import json
import struct
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

pdfmetrics.registerFont(TTFont("PacketSans", "Vera.ttf"))
pdfmetrics.registerFont(TTFont("PacketSans-Bold", "VeraBd.ttf"))

from .models import packets

HEADERS = ["id", "ts", "src_mac", "dst_mac", "src_ip", "dst_ip", "src_port", "dst_port",
           "protocol", "app_protocol", "length", "flags", "stream_id"]


def csv_rows(conn, stmt, headers=HEADERS):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, headers, extrasaction="ignore")
    writer.writeheader()
    yield buffer.getvalue()
    for item in conn.execute(stmt).mappings():
        buffer.seek(0)
        buffer.truncate(0)
        writer.writerow({key: "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")) else value
                         for key, value in item.items() if key in headers})
        yield buffer.getvalue()


def json_rows(conn, stmt):
    yield "["
    separator = ""
    for row in conn.execute(stmt).mappings():
        yield separator + json.dumps(dict(row), ensure_ascii=False)
        separator = ",\n"
    yield "]"


def ng_block(kind, data):
    size = 12 + ((len(data) + 3) & ~3)
    return struct.pack("<II", kind, size) + data + bytes(size - 12 - len(data)) + struct.pack("<I", size)


def raw_rows(conn, stmt, path, linktypes, ng=False, transform=None):
    if ng:
        yield ng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        for linktype in linktypes:
            yield ng_block(1, struct.pack("<HHI", linktype, 0, 32 * 1024**2))
    else:
        yield struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 32 * 1024**2, linktypes[0] if linktypes else 1)
    with path.open("rb") as raw:
        for row in conn.execute(stmt.add_columns(
            packets.c.raw_ref, packets.c.captured_length, packets.c.linktype,
        )).mappings():
            raw.seek(row["raw_ref"])
            data = raw.read(row["captured_length"])
            if transform is not None:
                data = transform(row, data)
                if data is None:
                    continue
            if ng:
                stamp = max(0, round(row["ts"] * 1_000_000))
                yield ng_block(6, struct.pack("<IIIII", linktypes.index(row["linktype"]), stamp >> 32,
                                             stamp & 0xFFFFFFFF, len(data), row["length"]) + data)
            else:
                seconds, fraction = divmod(round(row["ts"] * 1_000_000_000), 1_000_000_000)
                yield struct.pack("<IIII", seconds, fraction, len(data), row["length"]) + data


REPORT_ENGLISH = {
    "WireQuarry Yakalama Raporu": "WireQuarry Capture Report",
    "Yakalama raporu": "Capture report",
    "PAKET SAYISI": "PACKET COUNT",
    "TRAFİK HACMİ": "TRAFFIC VOLUME",
    "SÜRE": "DURATION",
    "Yakalama başlangıcı": "Capture start",
    "Protokol dağılımı": "Protocol breakdown",
    "Protokol": "Protocol",
    "Paket": "Packets",
    "Bayt": "Bytes",
    "WireQuarry / Yakalama analizi": "WireQuarry / Capture analysis",
}


def pdf_report(conn, stmt, filename, language="tr"):
    from sqlalchemy import func, select
    def text(label):
        return REPORT_ENGLISH[label] if language == "en" else label

    def grouped(number):
        value = f"{number:,}"
        return value if language == "en" else value.replace(",", ".")

    stream = io.BytesIO()
    pdf = canvas.Canvas(stream, pagesize=A4)
    pdf.setTitle(text("WireQuarry Yakalama Raporu"))
    width, height = A4
    pdf.setFillColor(colors.HexColor("#13182d"))
    pdf.rect(0, height - 144, width, 144, stroke=0, fill=1)
    pdf.setFillColor(colors.HexColor("#a69bff"))
    pdf.setFont("PacketSans-Bold", 12)
    pdf.drawString(48, height - 43, "WIREQUARRY")
    pdf.setFillColor(colors.white)
    pdf.setFont("PacketSans-Bold", 28)
    pdf.drawString(48, height - 80, text("Yakalama raporu"))
    pdf.setFont("PacketSans", 11)
    label = filename[:120]
    while pdfmetrics.stringWidth(label, "PacketSans", 11) > width - 104:
        label = label[:-1]
    pdf.drawString(48, height - 107, label + ("…" if len(label) < len(filename) else ""))
    filtered = stmt.order_by(None).subquery()
    count, traffic, start, end = conn.execute(select(func.count(), func.sum(filtered.c.length),
        func.min(filtered.c.ts), func.max(filtered.c.ts))).one()
    report = [(row.app_protocol, row.frames, row.volume) for row in conn.execute(
        select(filtered.c.app_protocol, func.count().label("frames"), func.sum(filtered.c.length).label("volume"))
        .group_by(filtered.c.app_protocol).order_by(func.count().desc(), filtered.c.app_protocol))]
    seconds = f"{end - start:.2f}" if start is not None else "0"
    if language == "tr":
        seconds = seconds.replace(".", ",")
    for idx, (label, value) in enumerate([
        (text("PAKET SAYISI"), grouped(count)), (text("TRAFİK HACMİ"), f"{grouped(traffic or 0)} B"),
        (text("SÜRE"), f"{seconds} s"),
    ]):
        x = 48 + 172 * idx
        pdf.setFillColor(colors.HexColor("#f0effa"))
        pdf.roundRect(x, height - 236, 155, 64, 8, stroke=0, fill=1)
        pdf.setFillColor(colors.HexColor("#51498d"))
        pdf.setFont("PacketSans-Bold", 9)
        pdf.drawString(x + 11, height - 193, label)
        pdf.setFillColor(colors.HexColor("#13182d"))
        pdf.setFont("PacketSans-Bold", 15)
        pdf.drawString(x + 11, height - 219, value)
    if start is not None:
        try:
            date = datetime.fromtimestamp(start, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            date = f"{start:.3f}"
        pdf.setFont("PacketSans", 10)
        pdf.drawString(48, height - 261, f"{text('Yakalama başlangıcı')}   {date}")
    pdf.setFont("PacketSans-Bold", 16)
    pdf.drawString(48, height - 307, text("Protokol dağılımı"))
    y = height - 343
    pdf.setFont("PacketSans-Bold", 10)
    pdf.drawString(56, y, text("Protokol"))
    pdf.drawRightString(348, y, text("Paket"))
    pdf.drawRightString(width - 56, y, text("Bayt"))
    for idx, (protocol, frames, volume) in enumerate(report):
        y -= 20
        if idx % 2 == 0:
            pdf.setFillColor(colors.HexColor("#f3f3fa"))
            pdf.rect(48, y - 5, width - 96, 19, fill=1, stroke=0)
        pdf.setFillColor(colors.HexColor("#202842"))
        pdf.setFont("PacketSans", 10)
        pdf.drawString(56, y, protocol)
        pdf.drawRightString(348, y, grouped(frames))
        pdf.drawRightString(width - 56, y, grouped(volume))
    pdf.setStrokeColor(colors.HexColor("#d8d9e5"))
    pdf.line(48, 47, width - 48, 47)
    pdf.setFillColor(colors.HexColor("#575971"))
    pdf.setFont("PacketSans", 9)
    pdf.drawString(48, 32, text("WireQuarry / Yakalama analizi"))
    pdf.drawRightString(width - 48, 32, "1")
    pdf.showPage()
    pdf.save()
    return stream.getvalue()
