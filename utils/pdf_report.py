from pathlib import Path
from io import BytesIO
from xml.sax.saxutils import escape

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate, Table, TableStyle,
    Paragraph, Spacer
)

def generate_pdf(history, output_path=None):
    if isinstance(history, pd.DataFrame):
        df = history.copy()
    else:
        df = pd.DataFrame(history)

    if df.empty:
        df = pd.DataFrame([{"Message": "No scan records available"}])

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=landscape(A4),
        rightMargin=30,
        leftMargin=30,
        topMargin=30,
        bottomMargin=30
    )

    styles = getSampleStyleSheet()
    story = [
        Paragraph("PhishShift AI - Scan Report", styles["Title"]),
        Spacer(1, 16)
    ]

    table_data = [[str(col) for col in df.columns]]

    for row in df.fillna("").itertuples(index=False, name=None):
        table_data.append([
            Paragraph(escape(str(value)), styles["BodyText"])
            for value in row
        ])

    table = Table(table_data, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#123B70")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#EAF2FB")]),
        ("PADDING", (0, 0), (-1, -1), 7)
    ]))

    story.append(table)
    document.build(story)

    pdf_bytes = buffer.getvalue()

    if output_path:
        Path(output_path).write_bytes(pdf_bytes)

    return pdf_bytes
