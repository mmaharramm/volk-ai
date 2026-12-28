"""PDF and .docx reports are read in a separate bounded process; the file itself is not kept."""
from __future__ import annotations

import io
import zipfile

import pytest

from app.report_files import ReportFileError, kind_for_filename, read_report_file


def _pdf(body: bytes | None = None) -> bytes:
    text = body if body is not None else b"BT /F1 12 Tf 72 720 Td (Synthetic report for evil-site[.]com) Tj ET"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length %d >>\nstream\n" % len(text) + text + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode() + b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    return bytes(out)


def _docx(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", files.pop("word/document.xml"))
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


DOC_XML = b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello report evil-site[.]com</w:t></w:r></w:p></w:body></w:document>'


def test_pdf_and_docx_text_is_read_in_a_separate_process():
    pdf = read_report_file("threat.pdf", _pdf())
    assert pdf["kind"] == "pdf" and "evil-site[.]com" in pdf["text"] and pdf["pages"] == 1
    assert len(pdf["sha256"]) == 64 and "data" not in pdf
    doc = read_report_file("threat.docx", _docx({"word/document.xml": DOC_XML}))
    assert doc["kind"] == "docx" and "Hello report" in doc["text"]
    assert kind_for_filename("x.PDF") == "pdf" and kind_for_filename("x.docm") is None


def test_scanned_pdf_without_text_gets_the_exact_answer():
    with pytest.raises(ReportFileError) as err:
        read_report_file("scan.pdf", _pdf(b"BT ET"))
    assert str(err.value) == "This PDF contains only pictures. Paste the text instead."


def test_bad_extension_oversize_and_damaged_files_are_refused():
    with pytest.raises(ReportFileError, match="PDF or .docx"):
        read_report_file("notes.txt", b"hello")
    with pytest.raises(ReportFileError, match="10 MB"):
        read_report_file("big.pdf", b"%PDF-" + b"0" * (10 * 1024 * 1024))
    with pytest.raises(ReportFileError, match="valid PDF"):
        read_report_file("broken.pdf", b"not a pdf")
    with pytest.raises(ReportFileError, match="valid .docx"):
        read_report_file("broken.docx", b"not a zip")


def test_docx_macros_doctype_and_zip_bombs_are_refused():
    with pytest.raises(ReportFileError, match="macros"):
        read_report_file("a.docx", _docx({"word/document.xml": DOC_XML, "word/vbaProject.bin": b"x"}))
    with pytest.raises(ReportFileError, match="document type"):
        read_report_file("b.docx", _docx({"word/document.xml": b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]>" + DOC_XML}))
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", DOC_XML)
        z.writestr("word/huge.bin", b"0" * (51 * 1024 * 1024))
    with pytest.raises(ReportFileError, match="unpacked Word file is too large"):
        read_report_file("bomb.docx", bomb.getvalue())
