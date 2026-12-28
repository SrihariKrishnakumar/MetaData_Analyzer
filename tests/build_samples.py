"""Generate small, harmless analyzer fixtures under tests/samples."""

from io import BytesIO
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from openpyxl import Workbook
from PIL import Image
from pypdf import PdfWriter


SAMPLES = Path(__file__).parent / "samples"


def _write_zip(path, entries):
    with ZipFile(path, "w", ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)


def _write_pdf(path, include_javascript=False):
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    if include_javascript:
        writer.add_js("app.alert('harmless fixture')")
    with path.open("wb") as output:
        writer.write(output)


def _write_image(path, trailing_bytes=b""):
    image = Image.new("RGB", (2, 2), "white")
    output = BytesIO()
    image.save(output, format="PNG")
    path.write_bytes(output.getvalue() + trailing_bytes)


def _write_workbook(path, suspicious=False):
    workbook = Workbook()
    sheet = workbook.active
    sheet.append(["value"])
    sheet.append(["=1+1" if suspicious else "1"])
    output = BytesIO()
    workbook.save(output)
    entries = []
    with ZipFile(BytesIO(output.getvalue()), "r") as source:
        entries.extend((info.filename, source.read(info)) for info in source.infolist())
    if suspicious:
        entries.append(("xl/vbaProject.bin", b"harmless macro placeholder"))
    _write_zip(path, entries)


def build_samples():
    directories = {
        "archive": SAMPLES / "archive",
        "dataset": SAMPLES / "dataset",
        "file_metadata": SAMPLES / "file_metadata",
        "office": SAMPLES / "office",
        "pdf": SAMPLES / "pdf",
        "url": SAMPLES / "url",
    }
    for directory in directories.values():
        directory.mkdir(parents=True, exist_ok=True)

    _write_zip(
        directories["archive"] / "clean.zip",
        [("readme.txt", b"Harmless archive fixture.")],
    )
    _write_zip(
        directories["archive"] / "suspicious.zip",
        [("../outside.txt", b"Harmless traversal-name fixture.")],
    )

    (directories["dataset"] / "clean.csv").write_text(
        "name,count\nalpha,1\nbeta,2\n",
        encoding="utf-8",
    )
    (directories["dataset"] / "suspicious.csv").write_text(
        "value\n=1+1\n",
        encoding="utf-8",
    )
    _write_workbook(directories["dataset"] / "clean.xlsx")
    _write_workbook(directories["dataset"] / "suspicious.xlsx", suspicious=True)

    _write_image(directories["file_metadata"] / "clean.png")
    _write_image(
        directories["file_metadata"] / "suspicious.png",
        b"harmless trailing-data fixture",
    )

    _write_zip(
        directories["office"] / "clean.docx",
        [("word/document.xml", b"<document />")],
    )
    _write_zip(
        directories["office"] / "suspicious.docx",
        [
            ("word/document.xml", b"<document />"),
            ("word/vbaProject.bin", b"harmless macro placeholder"),
        ],
    )

    _write_pdf(directories["pdf"] / "clean.pdf")
    _write_pdf(directories["pdf"] / "suspicious.pdf", include_javascript=True)

    (directories["url"] / "clean.html").write_text(
        "<html><head><title>Clean sample</title>"
        "<meta name='description' content='Harmless page'></head><body>OK</body></html>",
        encoding="utf-8",
    )
    (directories["url"] / "suspicious.html").write_text(
        "<html><body><form method='post' action='http://other.example/submit'>"
        "<input type='password'></form>"
        "<iframe hidden src='https://third.example/frame'></iframe>"
        "<script>eval(atob('THIS_IS_A_LONG_HARMLESS_TEST_STRING'))</script>"
        "</body></html>",
        encoding="utf-8",
    )


if __name__ == "__main__":
    build_samples()
