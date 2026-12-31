"""A file is read in full before it leaves Conclave, or it is refused with a reason."""

import io
import zipfile

import pytest
from conclave_contracts import attachment_text
from conclave_contracts.attachment_text import Unreadable, attachment_texts
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject


def office(**parts: str | bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in parts.items():
            zf.writestr(name.replace("__", "/"), content)
    return out.getvalue()


def docx(xml: str, **more) -> bytes:
    return office(**{"word__document.xml": f"<w:document>{xml}</w:document>", **more})


def pdf(text: str, *, password: str = "", attached: bytes = b"") -> bytes:
    """Its letters are stored as numbers of a font's own, as most programs do, so the raw bytes never spell the text."""
    w = PdfWriter()
    page = w.add_blank_page(400, 200)
    codes = {ch: i + 1 for i, ch in enumerate(sorted(set(text)))}
    cmap = DecodedStreamObject()
    pairs = "\n".join(f"<{i:02x}> <{ord(ch):04x}>" for ch, i in codes.items())
    cmap.set_data(
        f"1 begincodespacerange <00> <ff> endcodespacerange {len(codes)} beginbfchar\n{pairs}\nendbfchar".encode()
    )
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
            NameObject("/ToUnicode"): w._add_object(cmap),
        }
    )
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): w._add_object(font)})}
    )
    body = DecodedStreamObject()
    body.set_data(f"BT /F1 12 Tf 20 100 Td <{''.join(f'{codes[c]:02x}' for c in text)}> Tj ET".encode())
    page[NameObject("/Contents")] = w._add_object(body)
    if attached:
        w.add_attachment("inside.docx", attached)
    if password:
        w.encrypt(password, algorithm="AES-256")
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


def says(name: str, data: bytes) -> str:
    return "\n".join(attachment_texts(name, data))


def test_a_word_cut_by_formatting_is_whole_and_paragraphs_stay_apart():
    got = says(
        "a.docx",
        docx(
            "<w:p><w:r><w:t>PROJECT FAL</w:t></w:r><w:r><w:t>CON &amp; co</w:t></w:r></w:p><w:p><w:t>Next</w:t></w:p>"
        ),
    )
    assert "PROJECT FALCON & co\n" in got and "coNext" not in got


def test_links_and_files_inside_are_read():
    inner = office(xl__sharedStrings="", **{"xl__sharedStrings.xml": "<sst><si><t>FALCON</t></si></sst>"})
    got = says(
        "a.pptx",
        office(
            **{
                "ppt__embeddings__Sheet1.xlsx": inner,
                "ppt__slides___rels__slide1.xml.rels": '<R Target="https://x.test/?k=SECRET"/>',
            }
        ),
    )
    assert "FALCON" in got and "SECRET" in got


def test_pdf_text_is_read_and_so_is_what_is_attached_to_it():
    assert b"FALCON" not in pdf("PROJECT FALCON")
    assert "PROJECT FALCON" in says("a.pdf", pdf("PROJECT FALCON"))
    assert "INNER" in says("a.pdf", pdf("Cover", attached=docx("<w:t>INNER</w:t>")))
    assert "PROJECT FALCON" in says("renamed.txt", pdf("PROJECT FALCON"))


@pytest.mark.parametrize(
    ("name", "data", "why"),
    [
        ("a.docx", b"PK\x03\x04 cut short", "damaged"),
        ("a.docx", b"not a zip at all", "damaged"),
        (
            "a.docx",
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 99,
            "password protected or in an old Office format",
        ),
        ("a.pdf", b"%PDF-1.7 cut short", "damaged"),
        ("a.pdf", pdf("Hello", password="pw"), "password protected"),
        ("a.xlsm", office(**{"xl__vbaProject.bin": b"\0\1\2"}), "not a type of file"),
        (
            "a.docx",
            docx("", **{"word__media__image1.png": pdf("Hello", password="pw")}),
            "password protected",
        ),
        ("a.bin", b"\0\1\2\3", "not a type of file"),
    ],
)
def test_what_cannot_be_read_in_full_is_refused(name, data, why):
    with pytest.raises(Unreadable, match=why):
        attachment_texts(name, data)


def test_nothing_is_cut_off_without_saying_so(monkeypatch):
    nested = b"text"
    for _ in range(6):
        nested = office(**{"in.zip": nested})
    with pytest.raises(Unreadable, match="files inside files"):
        attachment_texts("a.zip", nested)
    monkeypatch.setattr(attachment_text, "MAX_TEXT", 1000)
    with pytest.raises(Unreadable, match="too much text"):
        attachment_texts("a.txt", b"x" * 1001)
    with pytest.raises(Unreadable, match="too much text"):
        attachment_texts("a.docx", docx("x" * 1001))


def test_pictures_and_plain_text_go_through():
    assert attachment_texts(
        "a.docx", docx("<w:t>Hi</w:t>", **{"word__media__image1.png": b"\x89PNG\r\n\x1a\n\0\0"})
    )
    attachment_texts("a.png", b"\x89PNG\r\n\x1a\n\0\0")
    assert (
        says("a.csv", "café".encode("latin-1")) == "café" and says("a.csv", "café".encode("utf-16")) == "café"
    )


def test_long_text_comes_in_pieces_that_overlap(monkeypatch):
    monkeypatch.setattr(attachment_text, "PIECE", 100)
    monkeypatch.setattr(attachment_text, "OVERLAP", 20)
    text = "".join(f"{i:04d} " for i in range(100))
    pieces = attachment_texts("a.txt", text.encode())
    assert max(map(len, pieces)) == 100 and len(pieces) > 5
    assert all(any(text[i : i + 20] in p for p in pieces) for i in range(len(text) - 20))
    monkeypatch.setattr(attachment_text, "MAX_BYTES", 10)
    with pytest.raises(Unreadable, match="larger than"):
        attachment_texts("a.txt", text.encode())
