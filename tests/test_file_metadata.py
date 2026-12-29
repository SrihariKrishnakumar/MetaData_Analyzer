from io import BytesIO
import hashlib
import struct
from zipfile import ZIP_DEFLATED, ZipFile

from PIL import Image, TiffImagePlugin
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, TextStringObject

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


def jpeg_bytes():
    output = BytesIO()
    Image.new("RGB", (2, 2), "white").save(output, format="JPEG")
    return output.getvalue()


def samsung_photo_editor_trailer():
    name = b"PhotoEditor_Re_Edit_Data"
    tag_header = struct.pack("<HH", 0, 0x0BA1)
    data_block = (
        tag_header
        + struct.pack("<I", len(name))
        + name
        + b'{"originalPath":"C:/private/photo.jpg"}'
    )
    directory = (
        b"SEFH"
        + struct.pack("<II", 101, 1)
        + tag_header
        + struct.pack("<II", len(data_block), len(data_block))
    )
    return data_block + directory + struct.pack("<I", len(directory)) + b"SEFT"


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


def archive_bytes(entries):
    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return output.getvalue()


def finding_explanations(result):
    return [finding["explanation"] for finding in result["findings"]]


def test_empty_file_returns_error_structure():
    result = analyze_file(b"", "empty.bin")

    assert result["file_type"] == "Empty file"
    assert result["metadata"]["size_bytes"] == 0
    assert result["findings"]
    assert result["risk_level"] == "Suspicious"
    assert result["sha256"] == hashlib.sha256(b"").hexdigest()


def test_unsupported_file_type_is_unable_to_assess():
    result = analyze_file(b"opaque file content", "unknown.bin")

    assert result["risk_level"] == "Unable to assess"
    assert result["findings"][0]["severity"] == "Low"
    assert "not supported" in finding_explanations(result)[0]
    assert result["sha256"] == hashlib.sha256(b"opaque file content").hexdigest()


def test_renamed_png_with_wrong_extension():
    result = analyze_file(png_bytes(), "photo.jpg")

    assert result["file_type"] == "PNG image"
    assert any("does not match" in finding for finding in finding_explanations(result))
    assert result["risk_level"] == "Suspicious"


def test_image_extracts_exif_and_flags_gps():
    result = analyze_file(png_bytes(with_exif=True), "photo.png")

    assert result["metadata"]["camera_make"] == "TestCameraMaker"
    assert result["metadata"]["camera_model"] == "TestCameraModel"
    assert result["metadata"]["software"] == "TestSoftware"
    assert result["metadata"]["gps"]["latitude"] == 12.582222
    assert result["metadata"]["gps"]["longitude"] == 78.942778
    assert any("GPS" in finding for finding in finding_explanations(result))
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
    assert "could not be parsed" in " ".join(finding_explanations(result))
    assert result["risk_level"] == "Unable to assess"


def test_oversized_image_returns_clear_error(monkeypatch):
    monkeypatch.setattr(
        "app.analyzers.file_metadata.MAX_IMAGE_PIXELS",
        1,
    )

    result = analyze_file(png_bytes(), "large.png")

    assert result["file_type"] == "PNG image"
    assert "maximum allowed size" in " ".join(finding_explanations(result))
    assert result["risk_level"] == "Unable to assess"


def test_zip_path_traversal_and_hidden_entries_are_listed():
    data = archive_bytes([
        ("../outside.txt", b"harmless"),
        (".private/notes.txt", b"harmless"),
    ])

    result = analyze_file(data, "sample.zip")
    explanations = finding_explanations(result)

    assert [entry["path"] for entry in result["metadata"]["archive_entries"]] == [
        "../outside.txt",
        ".private/notes.txt",
    ]
    assert any("path-traversal" in item for item in explanations)
    assert any("hidden dot-prefixed" in item for item in explanations)
    assert result["risk_level"] == "High risk"
    assert result["sha256"] == hashlib.sha256(data).hexdigest()


def test_archive_flags_executables_scripts_and_nested_archives():
    nested_archive = archive_bytes([("inside.txt", b"harmless")])
    result = analyze_file(archive_bytes([
        ("bin/tool.exe", b"not a real executable"),
        ("scripts/run.ps1", b"not a real script"),
        ("nested/payload", nested_archive),
    ]), "sample.zip")

    explanations = finding_explanations(result)
    assert any("executable or script" in item for item in explanations)
    assert any("nested archive" in item for item in explanations)


def test_valid_nested_3mf_is_reported_as_low_partial_check():
    model = archive_bytes([
        ("[Content_Types].xml", b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/></Types>'),
        ("3D/3dmodel.model", b'<model xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02"></model>'),
    ])

    result = analyze_file(archive_bytes([
        ("Models/cube.3mf", model),
    ]), "sample.zip")

    explanations = finding_explanations(result)
    assert any("3D model file" in item for item in explanations)
    assert any("only partly checked" in item for item in explanations)
    assert result["risk_level"] == "No warning signs found"
    assert result["metadata"]["3mf_entries"] == [
        "[Content_Types].xml",
        "3D/3dmodel.model",
    ]
    assert not any("nested archive" in item for item in explanations)


def test_fake_nested_3mf_containing_script_is_not_low():
    fake_model = archive_bytes([
        ("[Content_Types].xml", b"<Types />"),
        ("3D/3dmodel.model", b"<model />"),
        ("scripts/run.ps1", b"Write-Host 'test'"),
    ])

    result = analyze_file(archive_bytes([
        ("Models/fake.3mf", fake_model),
    ]), "sample.zip")

    explanations = finding_explanations(result)
    assert any("executable or script" in item for item in explanations)
    assert not any("3D model file" in item for item in explanations)
    assert result["risk_level"] == "High risk"


def test_docx_fake_vba_entry_is_flagged_as_macros():
    data = archive_bytes([
        ("word/document.xml", b"<document />"),
        ("word/vbaProject.bin", b"harmless placeholder"),
    ])

    result = analyze_file(data, "sample.docx")

    assert any("embedded VBA macros" in item for item in finding_explanations(result))
    assert result["risk_level"] == "High risk"


def test_office_external_links_embedded_objects_and_hidden_sheets():
    data = archive_bytes([
        ("xl/workbook.xml", b"""<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
          <sheets><sheet name="Visible" sheetId="1"/><sheet name="Hidden" sheetId="2" state="hidden"/></sheets>
        </workbook>"""),
        ("xl/externalLinks/externalLink1.xml", b"<externalLink />"),
        ("xl/embeddings/object1.bin", b"harmless placeholder"),
        ("xl/_rels/workbook.xml.rels", b"""<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
          <Relationship Id="rId1" Target="https://example.invalid/book.xlsx" TargetMode="External" Type="externalLink"/>
        </Relationships>"""),
    ])

    result = analyze_file(data, "sample.xlsx")
    explanations = finding_explanations(result)

    assert any("external-link data" in item for item in explanations)
    assert any("embedded objects" in item for item in explanations)
    assert any("hidden sheet" in item for item in explanations)


def test_pdf_javascript_launch_embedded_file_and_open_action_are_flagged():
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.add_js("app.alert('harmless test')")
    writer._root_object.update({
        NameObject("/OpenAction"): DictionaryObject({
            NameObject("/S"): NameObject("/JavaScript"),
            NameObject("/JS"): TextStringObject("app.alert('harmless test')"),
        }),
        NameObject("/TestLaunchAction"): DictionaryObject({
            NameObject("/S"): NameObject("/Launch"),
        }),
        NameObject("/TestEmbeddedFiles"): DictionaryObject({
            NameObject("/EmbeddedFiles"): DictionaryObject(),
        }),
    })
    output = BytesIO()
    writer.write(output)

    result = analyze_file(output.getvalue(), "sample.pdf")
    explanations = finding_explanations(result)

    assert any("JavaScript" in item for item in explanations)
    assert any("launch action" in item for item in explanations)
    assert any("embedded file" in item for item in explanations)
    assert any("automatic open action" in item for item in explanations)
    assert result["risk_level"] == "High risk"


def test_png_appended_bytes_are_detected():
    data = png_bytes() + b"hidden trailing payload"

    result = analyze_file(data, "image.png")

    assert any("after its IEND" in item for item in finding_explanations(result))
    assert result["sha256"] == hashlib.sha256(data).hexdigest()
    assert result["risk_level"] == "Suspicious"


def test_samsung_photo_editor_trailer_is_a_low_privacy_note_for_png_and_jpeg():
    private_value = b"C:/private/photo.jpg"
    trailer = samsung_photo_editor_trailer()
    note = "Contains phone photo-editor data, which may include file paths and edit history."

    for image, filename in (
        (png_bytes(), "image.png"),
        (jpeg_bytes(), "image.jpg"),
    ):
        result = analyze_file(image + trailer, filename)

        assert result["findings"] == [{"severity": "Low", "explanation": note}]
        assert result["risk_level"] == "No warning signs found"
        assert private_value.decode() not in repr(result)


def test_fake_seft_ending_remains_suspicious():
    for image, filename, marker_description in (
        (png_bytes(), "image.png", "IEND"),
        (jpeg_bytes(), "image.jpg", "end-of-image"),
    ):
        data = image + b"PhotoEditor_Re_Edit_Data" + b"\0\0SEFT"
        result = analyze_file(data, filename)

        assert result["findings"][0]["severity"] == "Medium"
        assert any(marker_description in item for item in finding_explanations(result))
        assert result["risk_level"] == "Suspicious"


def test_samsung_trailer_does_not_hide_extra_data_before_it():
    extra_data = (
        b"MZhidden-executable-data",
        b"PK\x03\x04hidden-zip-data",
        b"#!/bin/sh\nhidden-script",
    )
    for image, filename, marker_description in (
        (png_bytes(), "image.png", "IEND"),
        (jpeg_bytes(), "image.jpg", "end-of-image"),
    ):
        for extra in extra_data:
            data = image + extra + samsung_photo_editor_trailer()
            result = analyze_file(data, filename)

            assert result["findings"][0]["severity"] == "Medium"
            assert any(marker_description in item for item in finding_explanations(result))
            assert result["risk_level"] == "Suspicious"


def test_tiny_zip_bomb_simulation_is_flagged_without_extraction():
    payload = b"0" * (2 * 1024 * 1024)
    data = archive_bytes([("repetitive.txt", payload)])

    assert len(data) < 10_000
    result = analyze_file(data, "bomb.zip")

    assert any("extreme compression ratio" in item for item in finding_explanations(result))
    assert result["metadata"]["total_uncompressed_size"] == len(payload)
    assert result["risk_level"] == "High risk"


def test_archive_entry_count_limit_stops_before_reading_members(monkeypatch):
    data = archive_bytes([
        (f"entry-{index}.txt", b"")
        for index in range(5_001)
    ])

    def fail_if_member_is_opened(*_args, **_kwargs):
        raise AssertionError("Archive member content was read after the entry limit.")

    monkeypatch.setattr(ZipFile, "open", fail_if_member_is_opened)
    result = analyze_file(data, "many-entries.zip")

    assert result["risk_level"] == "Suspicious"
    assert result["metadata"]["archive_entry_count"] == 5_001
    assert result["metadata"]["archive_inspection_stopped"] is True
    assert "archive_entries" not in result["metadata"]
    assert result["findings"][0]["severity"] == "Medium"
    assert "5,000-entry inspection limit" in result["findings"][0]["explanation"]
    assert "before reading any entry contents" in result["findings"][0]["explanation"]


def test_archive_uncompressed_size_limit_stops_before_reading_members(monkeypatch):
    archive = bytearray(archive_bytes([("content.txt", b"harmless")]))
    central_directory = archive.index(b"PK\x01\x02")
    struct.pack_into("<I", archive, central_directory + 24, 1024 * 1024 * 1024 + 1)

    def fail_if_member_is_opened(*_args, **_kwargs):
        raise AssertionError("Archive member content was read after the size limit.")

    monkeypatch.setattr(ZipFile, "open", fail_if_member_is_opened)
    result = analyze_file(bytes(archive), "large-declared-size.zip")

    assert result["risk_level"] == "Suspicious"
    assert result["metadata"]["archive_entry_count"] == 1
    assert result["metadata"]["total_uncompressed_size"] == 1024 * 1024 * 1024 + 1
    assert result["metadata"]["archive_inspection_stopped"] is True
    assert "archive_entries" not in result["metadata"]
    assert result["findings"][0]["severity"] == "Medium"
    assert "more than 1 GiB" in result["findings"][0]["explanation"]
    assert "before reading any entry contents" in result["findings"][0]["explanation"]


def test_pdf_and_jpeg_appended_bytes_are_detected():
    pdf = minimal_pdf_bytes() + b"hidden"
    jpeg_output = BytesIO()
    Image.new("RGB", (2, 2), "white").save(jpeg_output, format="JPEG")
    clean_jpeg = jpeg_output.getvalue()
    jpeg = clean_jpeg + b"hidden\xff\xd9"

    pdf_result = analyze_file(pdf, "sample.pdf")
    jpeg_result = analyze_file(jpeg, "sample.jpg")
    clean_jpeg_result = analyze_file(clean_jpeg, "clean.jpg")

    assert any("after its final %%EOF" in item for item in finding_explanations(pdf_result))
    assert any("after its end-of-image" in item for item in finding_explanations(jpeg_result))
    assert not any("after its end-of-image" in item for item in finding_explanations(clean_jpeg_result))


def test_zip_appended_bytes_are_detected():
    data = archive_bytes([("file.txt", b"content")]) + b"hidden"

    result = analyze_file(data, "sample.zip")

    assert any("after its end-of-central-directory" in item for item in finding_explanations(result))
