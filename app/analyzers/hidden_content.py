"""Hidden-content checks for archives, Office documents, PDFs, and images."""

from io import BytesIO
from pathlib import PurePosixPath
import struct
from zipfile import BadZipFile, ZipFile

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from pypdf import PdfReader


MAX_OFFICE_XML_SIZE = 2 * 1024 * 1024
MAX_COMPRESSION_RATIO = 1000
MAX_ARCHIVE_ENTRIES = 5_000
MAX_TOTAL_UNCOMPRESSED_SIZE = 1024 * 1024 * 1024

EXECUTABLE_AND_SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".com", ".dll", ".exe", ".hta", ".jar",
    ".js", ".jse", ".lnk", ".msi", ".ps1", ".py", ".rb", ".scr",
    ".sh", ".vbe", ".vbs", ".wsf",
}
ARCHIVE_EXTENSIONS = {
    ".7z", ".ar", ".bz2", ".cab", ".gz", ".rar", ".tar", ".tgz",
    ".xz", ".zip",
}
EXECUTABLE_SIGNATURES = (b"MZ", b"\x7fELF", b"#!", b"\xca\xfe\xba\xbe")
ARCHIVE_SIGNATURES = (
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"Rar!\x1a\x07",
    b"7z\xbc\xaf\x27\x1c", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00",
)


def _finding(severity, explanation):
    return {"severity": severity, "explanation": explanation}


def _normalized_parts(name):
    return name.replace("\\", "/").split("/")


def _is_office(file_type):
    return file_type in {
        "Microsoft Word document",
        "Microsoft Excel workbook",
        "Microsoft PowerPoint presentation",
    }


def _read_office_xml(archive, info):
    if info.file_size > MAX_OFFICE_XML_SIZE:
        return None
    with archive.open(info) as member:
        content = member.read(MAX_OFFICE_XML_SIZE + 1)
    if len(content) > MAX_OFFICE_XML_SIZE:
        return None
    return ElementTree.fromstring(content)


def _office_findings(archive, infos, file_type):
    findings = []
    normalized = {
        info.filename.replace("\\", "/").casefold(): info
        for info in infos
    }

    if any(name.rsplit("/", 1)[-1] == "vbaproject.bin" for name in normalized):
        findings.append(_finding(
            "High",
            "The Office package contains vbaProject.bin, indicating embedded VBA macros.",
        ))

    external_link_parts = [
        name for name in normalized
        if name.startswith("xl/externallinks/")
    ]
    if external_link_parts:
        findings.append(_finding(
            "Medium",
            "The workbook contains external-link data that may refer to content outside the file.",
        ))

    external_relationships = []
    relationship_parts = [
        info for name, info in normalized.items()
        if name.endswith(".rels")
    ]
    for info in relationship_parts:
        try:
            root = _read_office_xml(archive, info)
        except (DefusedXmlException, ElementTree.ParseError, ValueError):
            findings.append(_finding(
                "Medium",
                f"Office relationships in {info.filename!r} could not be inspected.",
            ))
            continue
        if root is None:
            findings.append(_finding(
                "Medium",
                f"Office relationships in {info.filename!r} exceed the XML scan limit.",
            ))
            continue
        for relationship in root:
            if relationship.attrib.get("TargetMode", "").casefold() == "external":
                external_relationships.append(info.filename)
                break
    if external_relationships and not external_link_parts:
        findings.append(_finding(
            "Medium",
            "The Office package has relationships pointing to external content.",
        ))

    embedded_parts = [
        name for name in normalized
        if "/embeddings/" in f"/{name}"
    ]
    if embedded_parts:
        findings.append(_finding(
            "High",
            "The Office package contains embedded objects.",
        ))

    if file_type == "Microsoft Excel workbook":
        workbook_info = normalized.get("xl/workbook.xml")
        if workbook_info is not None:
            try:
                root = _read_office_xml(archive, workbook_info)
            except (DefusedXmlException, ElementTree.ParseError, ValueError):
                findings.append(_finding(
                    "Medium",
                    "The Excel workbook sheet visibility could not be inspected.",
                ))
                root = None
            if root is None and workbook_info.file_size > MAX_OFFICE_XML_SIZE:
                findings.append(_finding(
                    "Medium",
                    "The Excel workbook XML exceeds the sheet-visibility scan limit.",
                ))
            if root is not None:
                hidden_sheets = [
                    sheet.attrib.get("name", "(unnamed sheet)")
                    for sheet in root.iter()
                    if sheet.tag.rsplit("}", 1)[-1] == "sheet"
                    and sheet.attrib.get("state", "visible").casefold() in {"hidden", "veryhidden"}
                ]
                if hidden_sheets:
                    findings.append(_finding(
                        "Medium",
                        "The workbook contains hidden sheet(s): " + ", ".join(hidden_sheets) + ".",
                    ))
    return findings


def archive_limit_findings(infos):
    entry_count = len(infos)
    total_uncompressed = sum(info.file_size for info in infos)
    metadata = {
        "archive_entry_count": entry_count,
        "total_uncompressed_size": total_uncompressed,
    }
    findings = []

    if entry_count > MAX_ARCHIVE_ENTRIES:
        findings.append(_finding(
            "Medium",
            f"The archive contains {entry_count:,} entries, exceeding the "
            f"{MAX_ARCHIVE_ENTRIES:,}-entry inspection limit. Inspection stopped "
            "before reading any entry contents.",
        ))
    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_SIZE:
        findings.append(_finding(
            "Medium",
            "The archive declares more than 1 GiB of uncompressed content. "
            "Inspection stopped before reading any entry contents.",
        ))
    metadata["archive_inspection_stopped"] = bool(findings)
    return findings, metadata


def _inspect_3mf_member(member_bytes, member_name):
    findings = []
    try:
        with ZipFile(BytesIO(member_bytes), "r") as archive:
            infos = archive.infolist()
            entry_count = len(infos)
            total_uncompressed = sum(info.file_size for info in infos)

            if entry_count > MAX_ARCHIVE_ENTRIES:
                return [
                    _finding(
                        "Medium",
                        f"Nested 3MF entry {member_name!r} contains {entry_count:,} entries, "
                        f"exceeding the {MAX_ARCHIVE_ENTRIES:,}-entry inspection limit.",
                    )
                ], None
            if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_SIZE:
                return [
                    _finding(
                        "Medium",
                        f"Nested 3MF entry {member_name!r} declares more than 1 GiB "
                        "of uncompressed content.",
                    )
                ], None

            names = [info.filename for info in infos]
            normalized_names = {
                info.filename.replace("\\", "/").casefold(): info
                for info in infos
            }

            for info in infos:
                name = info.filename
                path = name.replace("\\", "/")
                parts = _normalized_parts(name)
                suffix = PurePosixPath(path).suffix.casefold()

                if (
                    ".." in parts
                    or path.startswith("/")
                    or "\\" in name and name.startswith("\\")
                ):
                    findings.append(_finding(
                        "High",
                        f"Nested 3MF entry {name!r} contains a path-traversal or absolute path name.",
                    ))

                if suffix in EXECUTABLE_AND_SCRIPT_EXTENSIONS:
                    findings.append(_finding(
                        "High",
                        f"Nested 3MF entry {name!r} appears to be an executable or script.",
                    ))
                if suffix in ARCHIVE_EXTENSIONS or suffix == ".3mf":
                    findings.append(_finding(
                        "Medium",
                        f"Nested 3MF entry {name!r} appears to be a further archive.",
                    ))

                if not info.is_dir() and info.file_size:
                    try:
                        with archive.open(info) as member:
                            prefix = member.read(8)
                    except (BadZipFile, NotImplementedError, OSError, RuntimeError):
                        prefix = b""
                    if prefix.startswith(EXECUTABLE_SIGNATURES):
                        findings.append(_finding(
                            "High",
                            f"Nested 3MF entry {name!r} appears to be an executable or script.",
                        ))
                    if prefix.startswith(ARCHIVE_SIGNATURES):
                        findings.append(_finding(
                            "Medium",
                            f"Nested 3MF entry {name!r} appears to be a further archive.",
                        ))

                    ratio = (
                        float("inf") if info.compress_size == 0
                        else info.file_size / info.compress_size
                    )
                    if ratio > MAX_COMPRESSION_RATIO:
                        findings.append(_finding(
                            "High",
                            f"Nested 3MF entry {name!r} has an extreme compression ratio "
                            f"(over {MAX_COMPRESSION_RATIO}:1).",
                        ))

            content_types_info = normalized_names.get("[content_types].xml")
            model_info = next(
                (
                    info for name, info in normalized_names.items()
                    if not info.is_dir() and name.endswith(".model")
                ),
                None,
            )

            if content_types_info is not None and content_types_info.file_size <= MAX_OFFICE_XML_SIZE:
                try:
                    content_types = archive.read(content_types_info)
                    ElementTree.fromstring(content_types)
                except (DefusedXmlException, ElementTree.ParseError, ValueError):
                    content_types_info = None
            elif content_types_info is not None:
                content_types_info = None

            valid_structure = content_types_info is not None and model_info is not None
            if valid_structure and not findings:
                return [
                    _finding(
                        "Low",
                        "This is a 3D model file whose contents were only partly checked.",
                    )
                ], names

            if not findings:
                findings.append(_finding(
                    "Medium",
                    f"Nested 3MF entry {member_name!r} does not contain a valid 3MF structure.",
                ))
            return findings, names
    except (BadZipFile, OSError, RuntimeError, ValueError):
        return [
            _finding(
                "Medium",
                f"Nested 3MF entry {member_name!r} is not a readable ZIP package.",
            )
        ], None


def _archive_analysis(data, file_type):
    findings = []
    metadata = {}
    try:
        with ZipFile(BytesIO(data), "r") as archive:
            infos = archive.infolist()
            limit_findings, metadata = archive_limit_findings(infos)
            if limit_findings:
                return limit_findings, metadata

            metadata["archive_entries"] = [
                {
                    "path": info.filename,
                    "compressed_size": info.compress_size,
                    "uncompressed_size": info.file_size,
                }
                for info in infos
            ]

            for info in infos:
                name = info.filename
                path = name.replace("\\", "/")
                parts = _normalized_parts(name)
                if ".." in path or path.startswith("/"):
                    findings.append(_finding(
                        "High",
                        f"Archive entry {name!r} contains a path-traversal or absolute path name.",
                    ))

                hidden_parts = [
                    part for part in parts
                    if part.startswith(".") and part not in {".", ".."}
                ]
                if hidden_parts:
                    findings.append(_finding(
                        "Medium",
                        f"Archive entry {name!r} includes a hidden dot-prefixed file or folder.",
                    ))

                suffix = PurePosixPath(path).suffix.casefold()
                prefix = b""
                if suffix == ".3mf":
                    if info.file_size > MAX_TOTAL_UNCOMPRESSED_SIZE:
                        findings.append(_finding(
                            "Medium",
                            f"Archive entry {name!r} contains a 3MF package that exceeds "
                            "the 1 GiB nested inspection size limit.",
                        ))
                    else:
                        try:
                            with archive.open(info) as member:
                                member_bytes = member.read(MAX_TOTAL_UNCOMPRESSED_SIZE + 1)
                            if len(member_bytes) > MAX_TOTAL_UNCOMPRESSED_SIZE:
                                findings.append(_finding(
                                    "Medium",
                                    f"Archive entry {name!r} contains a 3MF package that exceeds "
                                    "the 1 GiB nested inspection size limit.",
                                ))
                            else:
                                three_mf_findings, inner_names = _inspect_3mf_member(
                                    member_bytes,
                                    name,
                                )
                                findings.extend(three_mf_findings)
                                if inner_names is not None:
                                    metadata["3mf_entries"] = inner_names
                        except (BadZipFile, NotImplementedError, OSError, RuntimeError) as exc:
                            findings.append(_finding(
                                "Medium",
                                f"Archive entry {name!r} could not be inspected as a 3MF package "
                                f"({exc.__class__.__name__}).",
                            ))
                elif not info.is_dir() and info.file_size and (
                    suffix not in EXECUTABLE_AND_SCRIPT_EXTENSIONS
                    and suffix not in ARCHIVE_EXTENSIONS
                ):
                    try:
                        with archive.open(info) as member:
                            prefix = member.read(8)
                    except (BadZipFile, NotImplementedError, OSError, RuntimeError) as exc:
                        findings.append(_finding(
                            "Medium",
                            f"Archive entry {name!r} could not be signature-checked "
                            f"({exc.__class__.__name__}).",
                        ))
                if suffix in EXECUTABLE_AND_SCRIPT_EXTENSIONS or prefix.startswith(EXECUTABLE_SIGNATURES):
                    findings.append(_finding(
                        "High",
                        f"Archive entry {name!r} appears to be an executable or script.",
                    ))
                if suffix in ARCHIVE_EXTENSIONS or prefix.startswith(ARCHIVE_SIGNATURES):
                    findings.append(_finding(
                        "Medium",
                        f"Archive entry {name!r} appears to be a nested archive.",
                    ))

                if info.file_size:
                    ratio = (
                        float("inf") if info.compress_size == 0
                        else info.file_size / info.compress_size
                    )
                    if ratio > MAX_COMPRESSION_RATIO:
                        findings.append(_finding(
                            "High",
                            f"Archive entry {name!r} has an extreme compression ratio "
                            f"(over {MAX_COMPRESSION_RATIO}:1).",
                        ))

            if _is_office(file_type):
                findings.extend(_office_findings(archive, infos, file_type))
    except (BadZipFile, OSError, RuntimeError, ValueError) as exc:
        raise ValueError("Archive could not be parsed") from exc
    return findings, metadata


def _walk_pdf(root):
    pending = [root]
    seen = set()
    while pending:
        value = pending.pop()
        if hasattr(value, "get_object"):
            value = value.get_object()
        identity = id(value)
        if identity in seen:
            continue
        seen.add(identity)

        if isinstance(value, dict):
            yield value
            pending.extend(value.values())
        elif isinstance(value, (list, tuple)):
            pending.extend(value)


def _pdf_findings(data):
    try:
        reader = PdfReader(BytesIO(data), strict=True)
        root = reader.trailer["/Root"].get_object()
        objects = list(_walk_pdf(root))
    except Exception as exc:
        raise ValueError("PDF could not be parsed") from exc

    findings = []
    has_javascript = any(
        "/JS" in item
        or "/JavaScript" in item
        or str(item.get("/S", "")) == "/JavaScript"
        for item in objects
    )
    has_launch = any(str(item.get("/S", "")) == "/Launch" for item in objects)
    has_embedded_files = any(
        key in item for item in objects
        for key in ("/EmbeddedFiles", "/EmbeddedFile", "/EF", "/AF")
    )
    if has_javascript:
        findings.append(_finding(
            "High",
            "The PDF contains JavaScript that may run inside a PDF viewer.",
        ))
    if has_launch:
        findings.append(_finding(
            "High",
            "The PDF contains a launch action that may open or run another file.",
        ))
    if has_embedded_files:
        findings.append(_finding(
            "High",
            "The PDF contains embedded file content.",
        ))
    if root.get("/OpenAction") is not None:
        findings.append(_finding(
            "High",
            "The PDF has an automatic open action that may run when the document is opened.",
        ))
    return findings


def _jpeg_end_offset(data):
    if not data.startswith(b"\xff\xd8"):
        return None

    position = 2
    in_scan = False
    while position < len(data):
        if in_scan:
            marker_start = data.find(b"\xff", position)
            if marker_start < 0:
                return None
            marker_position = marker_start + 1
            while marker_position < len(data) and data[marker_position] == 0xff:
                marker_position += 1
            if marker_position >= len(data):
                return None
            marker = data[marker_position]
            if marker == 0x00 or 0xD0 <= marker <= 0xD7:
                position = marker_position + 1
                continue
            position = marker_position + 1
            in_scan = False
        else:
            if data[position] != 0xff:
                return None
            marker_position = position + 1
            while marker_position < len(data) and data[marker_position] == 0xff:
                marker_position += 1
            if marker_position >= len(data):
                return None
            marker = data[marker_position]
            position = marker_position + 1

        if marker == 0xd9:
            return position
        if marker in {0xd8, 0x01} or 0xd0 <= marker <= 0xd7:
            continue
        if position + 2 > len(data):
            return None
        segment_length = struct.unpack(">H", data[position:position + 2])[0]
        if segment_length < 2 or position + segment_length > len(data):
            return None
        position += segment_length
        if marker == 0xda:
            in_scan = True
    return None


def _png_end_offset(data):
    position = 8
    while position + 12 <= len(data):
        length = struct.unpack(">I", data[position:position + 4])[0]
        chunk_type = data[position + 4:position + 8]
        chunk_end = position + 12 + length
        if chunk_end > len(data):
            return None
        if chunk_type == b"IEND":
            return chunk_end
        position = chunk_end
    return None


def _valid_samsung_photo_editor_trailer(data, image_end):
    trailer = data[image_end:]
    if len(trailer) < 20 or trailer[-4:] != b"SEFT":
        return False

    directory_length = struct.unpack("<I", trailer[-8:-4])[0]
    if directory_length < 24 or directory_length >= 0x10000:
        return False
    directory_start = len(trailer) - 8 - directory_length
    if directory_start < 0:
        return False

    directory = trailer[directory_start:directory_start + directory_length]
    if directory[:4] != b"SEFH":
        return False
    version, count = struct.unpack("<II", directory[4:12])
    if version != 101 or count == 0 or directory_length != 12 + count * 12:
        return False

    intervals = []
    has_photo_editor_data = False
    for index in range(count):
        entry_start = 12 + index * 12
        entry = directory[entry_start:entry_start + 12]
        if entry[:2] != b"\0\0":
            return False
        block_type, block_offset, block_size = struct.unpack("<HII", entry[2:])
        if block_offset < block_size or block_offset > directory_start or block_size < 8:
            return False
        block_start = directory_start - block_offset
        block_end = block_start + block_size
        if block_start < 0 or block_end > directory_start:
            return False

        block = trailer[block_start:block_end]
        if block[:4] != entry[:4]:
            return False
        name_length = struct.unpack("<I", block[4:8])[0]
        if name_length == 0 or name_length > block_size - 8:
            return False
        has_photo_editor_data |= (
            block_type == 0x0BA1
            and block[8:8 + name_length] == b"PhotoEditor_Re_Edit_Data"
        )
        intervals.append((block_start, block_end))

    position = 0
    for block_start, block_end in sorted(intervals):
        if block_start != position:
            return False
        position = block_end
    return position == directory_start and has_photo_editor_data


def _trailing_finding(data, file_type):
    if file_type == "PDF":
        marker = b"%%EOF"
        end = data.rfind(marker)
        if end >= 0 and data[end + len(marker):].strip(b"\x00\t\n\f\r "):
            return _finding(
                "Medium",
                "The PDF contains non-whitespace bytes after its final %%EOF marker.",
            )
    elif file_type == "JPEG image":
        end = _jpeg_end_offset(data)
        if end is not None and end < len(data):
            if _valid_samsung_photo_editor_trailer(data, end):
                return _finding(
                    "Low",
                    "Contains phone photo-editor data, which may include file paths and edit history.",
                )
            return _finding("Medium", "The JPEG contains bytes after its end-of-image marker.")
    elif file_type == "PNG image":
        end = _png_end_offset(data)
        if end is not None and end < len(data):
            if _valid_samsung_photo_editor_trailer(data, end):
                return _finding(
                    "Low",
                    "Contains phone photo-editor data, which may include file paths and edit history.",
                )
            return _finding("Medium", "The PNG contains bytes after its IEND end-of-image chunk.")
    elif file_type == "GIF image":
        end = data.rfind(b"\x3b")
        if end >= 0 and end + 1 < len(data):
            return _finding("Medium", "The GIF contains bytes after its trailer marker.")
    elif file_type == "ZIP archive" or _is_office(file_type):
        end = data.rfind(b"PK\x05\x06")
        if end >= 0 and end + 22 <= len(data):
            comment_length = struct.unpack(">H", data[end + 20:end + 22])[0]
            archive_end = end + 22 + comment_length
            if archive_end <= len(data) and archive_end < len(data):
                return _finding(
                    "Medium",
                    "The ZIP package contains bytes after its end-of-central-directory record.",
                )
    return None


def analyze_hidden_content(data, file_type):
    """Return structured findings and metadata without extracting archive members."""
    findings = []
    metadata = {}
    if file_type in {"ZIP archive"} or _is_office(file_type):
        archive_findings, archive_metadata = _archive_analysis(data, file_type)
        findings.extend(archive_findings)
        metadata.update(archive_metadata)
    elif file_type == "PDF":
        findings.extend(_pdf_findings(data))

    trailing_finding = _trailing_finding(data, file_type)
    if trailing_finding:
        findings.append(trailing_finding)
    return findings, metadata
