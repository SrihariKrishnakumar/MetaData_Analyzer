from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from PIL import Image, TiffImagePlugin

from app.analyzers.file_metadata import analyze_file


def png_bytes(with_exif=False):
    output = BytesIO()
    image = Image.new("RGB", (2, 2), "white")
    exif = image.getexif()
    if with_exif:
        exif[271] = "TestCameraMaker"
        exif[272] = "TestCameraModel"
        exif[305] = "TestSoftware"
        exif[306] = "2026:12:26 12:00:00"
        exif[34853] = {
            1: "N",
            2: (
                TiffImagePlugin.IFDRational(12, 1),
                TiffImagePlugin.IFDRational(34, 1),
                TiffImagePlugin.IFDRational(56, 1),
            ),
            3: "E",
            4: (
                TiffImagePlugin.IFDRational(78, 1),
                TiffImagePlugin.IFDRational(56, 1),
                TiffImagePlugin.IFDRational(34, 1),
            ),
        }
    image.save(output, format="PNG", exif=exif)
    return output.getvalue()


def minimal_pdf_bytes():
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] >>",
        b"<< /Author (Test Author) /Creator (Test Creator) /Producer (Test Producer) "
        b"/CreationDate (D:20261226120000Z) /ModDate (D:20261226130000Z) >>",
    ]
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{number} 0 obj\n".encode("ascii"))
        pdf.extend(body)
        pdf.extend(b"\nendobj\n")

    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 4 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)


def office_zip_bytes():
    core_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties
 xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/"
 xmlns:dcterms="http://purl.org/dc/terms/"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
 <dc:creator>Test Author</dc:creator>
 <cp:lastModifiedBy>Test Modifier</cp:lastModifiedBy>
 <dcterms:created xsi:type="dcterms:W3CDTF">2026-12-26T12:00:00Z</dcterms:created>
 <dcterms:modified xsi:type="dcterms:W3CDTF">2026-12-26T13:00:00Z</dcterms:modified>
</cp:coreProperties>"""
    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        archive.writestr("word/document.xml", b"<document />")
        archive.writestr("docProps/core.xml", core_xml)
    return output.getvalue()


def test_empty_file_returns_error_structure():
    result = analyze_file(b"", "empty.bin")

    assert result["file_type"] == "Empty file"
    assert result["metadata"]["size_bytes"] == 0
    assert result["findings"]
    assert result["risk_level"] == "Suspicious"


def test_renamed_png_with_wrong_extension():
    result = analyze_file(png_bytes(), "photo.jpg")

    assert result["file_type"] == "PNG image"
    assert any("does not match" in finding for finding in result["findings"])
    assert result["risk_level"] == "Suspicious"


def test_image_extracts_exif_and_flags_gps():
    result = analyze_file(png_bytes(with_exif=True), "photo.png")

    assert result["metadata"]["camera_make"] == "TestCameraMaker"
    assert result["metadata"]["camera_model"] == "TestCameraModel"
    assert result["metadata"]["software"] == "TestSoftware"
    assert result["metadata"]["gps"]["latitude"] == 12.582222
    assert result["metadata"]["gps"]["longitude"] == 78.942778
    assert any("GPS" in finding for finding in result["findings"])
    assert result["risk_level"] == "Suspicious"


def test_pdf_metadata_is_extracted():
    result = analyze_file(minimal_pdf_bytes(), "document.pdf")

    assert result["file_type"] == "PDF"
    assert result["metadata"]["author"] == "Test Author"
    assert result["metadata"]["creator"] == "Test Creator"
    assert result["metadata"]["producer"] == "Test Producer"
    assert result["metadata"]["creation_date"]
    assert result["metadata"]["modification_date"]
    assert result["risk_level"] == "No warning signs found"


def test_office_document_core_properties_are_extracted():
    result = analyze_file(office_zip_bytes(), "document.docx")

    assert result["file_type"] == "Microsoft Word document"
    assert result["metadata"]["author"] == "Test Author"
    assert result["metadata"]["last_modified_by"] == "Test Modifier"
    assert result["metadata"]["created"] == "2026-12-26T12:00:00Z"
    assert result["metadata"]["modified"] == "2026-12-26T13:00:00Z"
    assert result["risk_level"] == "No warning signs found"


def test_corrupt_jpeg_returns_clear_error():
    result = analyze_file(b"\xff\xd8\xffbroken-image-data", "corrupt.jpg")

    assert result["file_type"] == "JPEG image"
    assert "could not be parsed" in " ".join(result["findings"])
    assert result["risk_level"] == "Suspicious"


def test_oversized_image_returns_clear_error(monkeypatch):
    monkeypatch.setattr(
        "app.analyzers.file_metadata.MAX_IMAGE_PIXELS",
        1,
    )

    result = analyze_file(png_bytes(), "large.png")

    assert result["file_type"] == "PNG image"
    assert "maximum allowed size" in " ".join(result["findings"])
    assert result["risk_level"] == "Suspicious"
