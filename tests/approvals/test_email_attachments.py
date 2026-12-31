"""An email's attachments are read in full before anyone is asked to approve it."""

import io
import uuid
import zipfile

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture()
def email(apps, tmp_path):
    """Attach a file to an email from Ana to Ben, and return what the approval gate answers."""
    f = CoreFactory(apps)
    desk = f.group("desk", "Desk")
    ana, ben = f.principal("ana", "Ana", groups=[desk]), f.principal("ben", "Ben", groups=[desk])
    role = f"mailer_{f.tag}"
    ok(
        f.s.post(
            "/v1/agent-definitions",
            json={"role": role, "version": 1, "tools": ["actions.email_send"], "description": "test"},
        )
    )
    room = f.space(ana, [ben], name="Deal")

    def send(
        name: str, data: bytes | None, *, stored: str = "Nothing to see", inline: str | None = None
    ) -> dict:
        art = f.upload(room, ana, name, kind="text", text=stored)
        path = tmp_path / f"{uuid.uuid4().hex}-{name}"
        path.write_bytes(data or b"")
        f.sql(
            "update artifact set uri = %s, inline_content = %s where artifact_id = %s",
            f"file://{path}",
            inline,
            art,
        )
        task = f.task(room, ana, role=role)["task_id"]
        args = {"to": [ben], "subject": "Hello", "body": "See attached", "attachments": [art]}
        return ok(
            f.s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": task, "tool": "actions.email_send", "args": args},
            )
        )

    return send


def docx(text: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("word/document.xml", f"<w:p><w:t>{text[:6]}</w:t><w:t>{text[6:]}</w:t></w:p>")
    return out.getvalue()


KEY = "AKIAIOSFODNN7EXAMPLE"


def test_a_clean_file_waits_for_approval(email):
    for got in (
        email("Memo.docx", docx("Quarterly summary")),
        email("Chart.html", None, inline="<p>Quarterly summary</p>"),
    ):
        assert got["status"] == "approval_required", got


@pytest.mark.parametrize(
    "send",
    [
        lambda email: email("Memo.docx", docx(KEY)),
        lambda email: email("Page.html", None, inline=f"<p>{KEY}</p>"),
        lambda email: email("Scan.png", b"\x89PNG\r\n\x1a\n", stored=f"Read from the picture: {KEY}"),
    ],
    ids=["a word cut by formatting", "a page made here", "words read from a scan"],
)
def test_a_secret_stops_it(email, send):
    got = send(email)
    assert got["status"] == "declined" and "blocked by DLP" in got["reason"]


@pytest.mark.parametrize("name", ["Memo.docx", "Memo.pdf"])
def test_a_file_that_cannot_be_read_is_not_sent_and_says_why(email, name):
    got = email(name, b"cut short")
    assert got["status"] == "declined"
    assert (
        got["reason"]
        == f"{name} can't be checked for sensitive content, so it can't be sent: it is damaged or password protected."
    )
