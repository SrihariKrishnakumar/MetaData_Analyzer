from pathlib import PurePosixPath
from io import BytesIO
from zipfile import BadZipFile, ZipFile
import hashlib

from defusedxml import ElementTree
from PIL import ExifTags, Image, UnidentifiedImageError
from pypdf import PdfReader

from .base import common_result
from .hidden_content import analyze_hidden_content


MAX_INDIVIDUAL_MEMBER_SIZE = 10 * 1024 * 1024
MAX_XML_SIZE = 2 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


def detect_file_type(data):
    return _detect_type(data)


def _detect_type(data):
    if data.startswith(b"\xFF\xD8\xFF"):
        return "JPEG image"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF image"
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF image"
    if data.startswith(b"BM"):
        return "BMP image"
    if data.startswith(b"%PDF-"):
        return "PDF"
    if data.startswith(b"PK\x03\x04"):
        try:
            with ZipFile(BytesIO(data), "r") as archive:
                names = set(archive.namelist())
                if "word/document.xml" in names:
                    return "Microsoft Word document"
                if "xl/workbook.xml" in names:
                    return "Microsoft Excel workbook"
                if "ppt/presentation.xml" in names:
                    return "Microsoft PowerPoint presentation"
        except (BadZipFile, OSError, RuntimeError):
            return "ZIP archive"
        return "ZIP archive"
    if not data:
        return "Empty file"
    return "Unknown"


def _expected_type_for_extension(filename):
    extension = PurePosixPath(filename or "").suffix.lower()
    mapping = {
        ".jpg": "JPEG image",
        ".jpeg": "JPEG image",
        ".png": "PNG image",
        ".gif": "GIF image",
        ".tif": "TIFF image",
        ".tiff": "TIFF image",
        ".bmp": "BMP image",
        ".pdf": "PDF",
        ".docx": "Microsoft Word document",
        ".xlsx": "Microsoft Excel workbook",
        ".pptx": "Microsoft PowerPoint presentation",
        ".zip": "ZIP archive",
    }
    return mapping.get(extension)


def _value(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _gps_coordinate(value, reference):
    if not value or len(value) != 3:
        return None

    def as_float(part):
        if hasattr(part, "numerator") and hasattr(part, "denominator"):
            return float(part.numerator) / float(part.denominator) if part.denominator else 0.0
        return float(part)

    degrees = as_float(value[0])
    minutes = as_float(value[1])
    seconds = as_float(value[2])
    coordinate = degrees + minutes / 60.0 + seconds / 3600.0
    if reference in ("S", "W"):
        coordinate = -coordinate
    return round(coordinate, 6)


def _extract_image_metadata(data):
    metadata = {}
    try:
        with Image.open(BytesIO(data)) as image:
            pixel_count = image.width * image.height
            if pixel_count > MAX_IMAGE_PIXELS:
                raise Image.DecompressionBombError(
                    f"Image exceeds the maximum allowed size of {MAX_IMAGE_PIXELS} pixels"
                )
            metadata.update({
                "width": image.width,
                "height": image.height,
                "format": image.format,
                "mode": image.mode,
            })
            exif = image.getexif()

            exif_names = {
                "Make": "camera_make",
                "Model": "camera_model",
                "Software": "software",
                "DateTime": "date",
                "DateTimeOriginal": "date_original",
                "DateTimeDigitized": "date_digitized",
                "Copyright": "copyright",
            }
            for tag_id, value in exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
                if tag_name in exif_names:
                    metadata[exif_names[tag_name]] = _value(value)

            gps_ifd = exif.get_ifd(34853) if hasattr(exif, "get_ifd") else {}
            latitude = _gps_coordinate(
                gps_ifd.get(2),
                gps_ifd.get(1),
            )
            longitude = _gps_coordinate(
                gps_ifd.get(4),
                gps_ifd.get(3),
            )
            if latitude is not None and longitude is not None:
                metadata["gps"] = {
                    "latitude": latitude,
                    "longitude": longitude,
                }
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
        if isinstance(exc, Image.DecompressionBombError):
            raise ValueError(
                f"Image exceeds the maximum allowed size of {MAX_IMAGE_PIXELS} pixels"
            ) from exc
        raise ValueError("Image could not be parsed") from exc

    return metadata


def _extract_pdf_metadata(data):
    try:
        reader = PdfReader(BytesIO(data), strict=True)
        document_info = reader.metadata
        if document_info is None:
            return {}
        return {
            "author": _value(document_info.author),
            "creator": _value(document_info.creator),
            "producer": _value(document_info.producer),
            "creation_date": _value(document_info.creation_date),
            "modification_date": _value(document_info.modification_date),
        }
    except Exception as exc:
        raise ValueError("PDF could not be parsed") from exc


def _extract_office_metadata(data):
    metadata = {}
    try:
        with ZipFile(BytesIO(data), "r") as archive:
            if "docProps/core.xml" not in archive.namelist():
                return metadata
            member = archive.getinfo("docProps/core.xml")
            if member.file_size > MAX_XML_SIZE:
                raise ValueError("Office core properties XML is too large")
            raw_xml = archive.read(member)

        root = ElementTree.fromstring(raw_xml)
        fields = {
            "{http://purl.org/dc/elements/1.1/}creator": "author",
            "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}lastModifiedBy": "last_modified_by",
            "{http://purl.org/dc/terms/}created": "created",
            "{http://purl.org/dc/terms/}modified": "modified",
            "{http://purl.org/dc/elements/1.1/}title": "title",
            "{http://purl.org/dc/elements/1.1/}subject": "subject",
        }
        for element in root:
            name = fields.get(element.tag)
            if name:
                metadata[name] = (element.text or "").strip()
    except (BadZipFile, OSError, RuntimeError, ValueError):
        raise ValueError("Office document could not be parsed")

    return metadata


def analyze_file(data, filename=""):
    if not isinstance(data, (bytes, bytearray)):
        return common_result(
            findings=["The input was not readable as file bytes."],
            risk_level="Unable to assess",
        )

    data = bytes(data)
    sha256 = hashlib.sha256(data).hexdigest()
    if not data:
        return common_result(
            file_type="Empty file",
            metadata={"size_bytes": 0},
            findings=["The file is empty."],
            risk_level="Suspicious",
            sha256=sha256,
        )

    detected_type = _detect_type(data)
    expected_type = _expected_type_for_extension(filename)
    findings = []
    metadata = {"size_bytes": len(data)}

    try:
        hidden_findings, hidden_metadata = analyze_hidden_content(data, detected_type)
        findings.extend(hidden_findings)
        metadata.update(hidden_metadata)
    except ValueError as exc:
        findings.insert(0, str(exc))
        return common_result(
            file_type=detected_type,
            metadata=metadata,
            findings=findings,
            risk_level="Unable to assess",
            sha256=sha256,
        )

    if metadata.get("archive_inspection_stopped"):
        return common_result(
            file_type=detected_type,
            metadata=metadata,
            findings=findings,
            risk_level="Suspicious",
            sha256=sha256,
        )

    if detected_type == "Unknown":
        findings.append({
            "severity": "Low",
            "explanation": "The file format is not supported for content analysis.",
        })
        return common_result(
            file_type=detected_type,
            metadata=metadata,
            findings=findings,
            risk_level="Unable to assess",
            sha256=sha256,
        )

    if expected_type and detected_type not in (expected_type, "Unknown"):
        findings.append(
            f"File extension does not match the detected file type: "
            f"extension indicates {expected_type}, but magic bytes indicate {detected_type}."
        )

    try:
        if detected_type.endswith("image"):
            metadata.update(_extract_image_metadata(data))
            if "gps" in metadata:
                findings.append("GPS coordinates are embedded in the image and may reveal a location.")
        elif detected_type == "PDF":
            metadata.update(_extract_pdf_metadata(data))
        elif detected_type in {
            "Microsoft Word document",
            "Microsoft Excel workbook",
            "Microsoft PowerPoint presentation",
        }:
            metadata.update(_extract_office_metadata(data))
    except ValueError as exc:
        findings.insert(0, str(exc))
        return common_result(
            file_type=detected_type,
            metadata=metadata,
            findings=findings,
            risk_level="Unable to assess",
            sha256=sha256,
        )

    risk_level = "Suspicious" if findings else "No warning signs found"

    return common_result(
        file_type=detected_type,
        metadata=metadata,
        findings=findings,
        risk_level=risk_level,
        sha256=sha256,
    )
