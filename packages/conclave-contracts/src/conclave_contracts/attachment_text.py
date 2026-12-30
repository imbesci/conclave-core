"""Everything a file says, for the checks that run before it leaves Conclave.

Core reads an attachment before anyone is asked to approve it, and the actions service reads it again before it is sent.
Both use this, so they agree. The rule is that a file is read in full or refused: ``Unreadable`` says why, in words the
person sending it can act on. Pictures are the exception, because words inside a picture can't be read here.
"""

from __future__ import annotations

import html
import io
import re
import time
import zipfile

MAX_BYTES = 25 * 1024 * 1024  # about what a mail server takes
MAX_TEXT = 100 * 1024 * 1024  # what is unpacked and what is read from it, together, in one attachment
MAX_PAGES = 5_000
MAX_SECONDS = 20.0
MAX_DEPTH = 3  # files inside files
PIECE, OVERLAP = 1_000_000, 8_192  # characters handed over at once, and repeated so nothing is split between two

_PICTURES = (
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".emf", ".wmf", ".ico", ".jp2", ".jfif", ".wdp",
    ".ttf", ".otf", ".woff", ".woff2", ".odttf", ".fntdata", ".mp3", ".m4a", ".wav", ".mp4", ".mov",
)  # fmt: skip
_PICTURE_STARTS = (b"\x89PNG\r\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"II*\x00", b"MM\x00*", b"RIFF")
_OFFICE = (".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".potx", ".odt", ".ods", ".odp", ".zip")
_OLD_OFFICE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # .doc, .xls, .ppt, and any Office file with a password
_MARKUP = (".xml", ".rels", ".vml", ".html", ".htm", ".xhtml", ".svg")
_HOLDS_TEXT = (_OLD_OFFICE, b"PK", b"%PDF-")
_UTF16 = (b"\xff\xfe", b"\xfe\xff")

_TAG = re.compile(r"<[^>]*>")
_BREAK = re.compile(r"</(?:\w+:)?(?:p|c|si|row|tr|td|th|li|div|h[1-6])>|<(?:\w+:)?(?:br|tab|cr)\b[^>]*>", re.IGNORECASE)
_LINK = re.compile(r"""\b(?:Target|href)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


class Unreadable(ValueError):
    """The file can't be read in full, so it can't be checked."""


class _Reading:
    def __init__(self) -> None:
        self.texts: list[str] = []
        self.size = 0
        self.until = time.monotonic() + MAX_SECONDS

    def add(self, text: str) -> None:
        self.room_for(len(text))
        for start in range(0, max(len(text) - OVERLAP, 1), PIECE - OVERLAP):
            if (piece := text[start : start + PIECE]).strip():
                self.texts.append(piece)

    def room_for(self, size: int) -> None:
        self.size += size
        if self.size > MAX_TEXT:
            raise Unreadable("it holds too much text to check")
        self.on_time()

    def on_time(self) -> None:
        if time.monotonic() > self.until:
            raise Unreadable("it takes too long to check")


def attachment_texts(name: str, data: bytes) -> list[str]:
    """The text of a file and of the files inside it, in pieces. Raises ``Unreadable`` when any of it can't be read."""
    if len(data) > MAX_BYTES:
        raise Unreadable(f"it is larger than {MAX_BYTES // 1024 // 1024} MB")
    reading = _Reading()
    _read(reading, name, data, 0)
    return reading.texts


def _read(reading: _Reading, name: str, data: bytes, depth: int) -> None:
    low = name.lower()
    if depth > MAX_DEPTH:
        raise Unreadable("it has too many files inside files")
    if data.startswith(_OLD_OFFICE):
        raise Unreadable("it is password protected or in an old Office format")
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")) or low.endswith(_OFFICE):
        _read_zip(reading, data, depth)
    elif data.lstrip()[:5] == b"%PDF-" or low.endswith(".pdf"):
        _read_pdf(reading, data, depth)
    elif data.startswith(_PICTURE_STARTS) or low.endswith(_PICTURES):
        reading.add(data[: MAX_TEXT // 4].decode("ascii", errors="ignore"))  # the notes some pictures carry
    else:
        _read_text(reading, low, data)


def _read_text(reading: _Reading, low: str, data: bytes) -> None:
    try:
        text = data.decode("utf-16" if data.startswith(_UTF16) else "utf-8-sig")
    except UnicodeDecodeError:
        if b"\x00" in data:
            raise Unreadable("it is not a type of file that can be checked") from None
        text = data.decode("latin-1")
    if "\x00" in text:
        raise Unreadable("it is not a type of file that can be checked")
    if low.endswith(_MARKUP):
        _add_markup(reading, text)
    else:
        reading.add(text)


def _add_markup(reading: _Reading, text: str) -> None:
    """Office cuts a word wherever its formatting changes, so tags are dropped both with and without a space."""
    reading.add("\n".join(html.unescape(a or b) for a, b in _LINK.findall(text)))
    spaced = html.unescape(_TAG.sub(" ", text))
    joined = html.unescape(_TAG.sub("", _BREAK.sub("\n", text)))
    reading.add(joined)
    if spaced.split() != joined.split():
        reading.add(spaced)


def _read_zip(reading: _Reading, data: bytes, depth: int) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                low = info.filename.lower()
                if info.is_dir() or "/printersettings/" in f"/{low}":
                    continue
                if info.flag_bits & 1:
                    raise Unreadable("it is password protected")
                if low.endswith(_PICTURES):
                    with zf.open(info) as f:
                        if not f.read(8).startswith(_HOLDS_TEXT):  # otherwise it is only named like a picture
                            continue
                reading.room_for(info.file_size)  # before unpacking it; no more than this is ever unpacked
                _read(reading, low, zf.read(info), depth + 1)
    except Unreadable:
        raise
    except Exception as exc:
        raise Unreadable("it is damaged or password protected") from exc


def _read_pdf(reading: _Reading, data: bytes, depth: int) -> None:
    from pypdf import PdfReader

    try:
        pdf = PdfReader(io.BytesIO(data))
        if pdf.is_encrypted and not pdf.decrypt(""):
            raise Unreadable("it is password protected")
        if len(pdf.pages) > MAX_PAGES:
            raise Unreadable("it has too many pages to check")
        for page in pdf.pages:
            reading.add(page.extract_text() or "")
            for note in page.annotations or []:
                about = note.get_object()
                action = about.get("/A")
                link = action.get_object().get("/URI") if action is not None else ""
                reading.add(f"{about.get('/Contents') or ''}\n{link or ''}")
        reading.add("\n".join(str(v) for v in (pdf.metadata or {}).values()))
        reading.add("\n".join(str(f.get("/V") or "") for f in (pdf.get_fields() or {}).values()))
        for name, copies in pdf.attachments.items():
            for inside in copies:
                _read(reading, name, inside, depth + 1)
    except Unreadable:
        raise
    except Exception as exc:
        raise Unreadable("it is damaged or password protected") from exc
