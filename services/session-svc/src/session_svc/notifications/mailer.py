"""Email for notifications and the morning brief, over SMTP or Amazon SES. Off unless configured.

``CONCLAVE_EMAIL_FROM`` is needed for both. SMTP: ``CONCLAVE_SMTP_HOST``, ``CONCLAVE_SMTP_PORT`` (587),
``CONCLAVE_SMTP_USER``, ``CONCLAVE_SMTP_PASSWORD`` and ``CONCLAVE_SMTP_TLS`` (``starttls``, ``tls`` or ``none``; ``none``
is for a relay on the same machine or network and never sends a password). SES: ``CONCLAVE_NOTIFY_EMAIL=ses``, with the
pod's AWS identity. Mail only ever goes to addresses in ``CONCLAVE_EMAIL_DOMAIN``.
"""

from __future__ import annotations

import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate


def _mode() -> str:
    if not os.environ.get("CONCLAVE_EMAIL_FROM", "").strip() or not _domains():
        return ""
    if os.environ.get("CONCLAVE_NOTIFY_EMAIL", "").strip().lower() == "ses":
        return "ses"
    return "smtp" if os.environ.get("CONCLAVE_SMTP_HOST", "").strip() else ""


def configured() -> bool:
    return bool(_mode())


def _domains() -> list[str]:
    return [d.strip().lower() for d in os.environ.get("CONCLAVE_EMAIL_DOMAIN", "").split(",") if d.strip()]


def address_of(person: dict) -> str | None:
    """The person's address inside the firm: their sign-in name, or their id at the firm's one domain."""
    domains = _domains()
    for candidate in (person.get("upn"), person["principal_id"]):
        local, _, domain = str(candidate or "").strip().partition("@")
        if (
            domain
            and domain.lower() in domains
            and local
            and not any(c.isspace() or c in ',;<>"' for c in local)
        ):
            return f"{local}@{domain.lower()}"
    pid = person["principal_id"]
    if (
        len(domains) == 1
        and pid.isascii()
        and pid.replace(".", "").replace("_", "").replace("-", "").isalnum()
    ):
        return f"{pid}@{domains[0]}"
    return None


def send(
    to: str, subject: str, text: str, html: str, *, message_id: str, unsubscribe_url: str | None = None
) -> None:
    """``message_id`` stays the same across retries, so a mail that was sent twice shows once in most clients."""
    msg = EmailMessage()
    sender = os.environ["CONCLAVE_EMAIL_FROM"].strip()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = " ".join(subject.split())[:200]
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = f"<{message_id}@{sender.rpartition('@')[2].strip(' >') or 'conclave'}>"
    msg["Auto-Submitted"] = "auto-generated"
    if unsubscribe_url:
        msg["List-Unsubscribe"] = f"<{unsubscribe_url}>"
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    if _mode() == "ses":
        import boto3

        boto3.client("sesv2").send_email(
            FromEmailAddress=sender,
            Destination={"ToAddresses": [to]},
            Content={"Raw": {"Data": msg.as_bytes()}},
        )
        return
    host, port = os.environ["CONCLAVE_SMTP_HOST"].strip(), int(os.environ.get("CONCLAVE_SMTP_PORT", "587"))
    tls = os.environ.get("CONCLAVE_SMTP_TLS", "starttls").strip().lower()
    user, password = os.environ.get("CONCLAVE_SMTP_USER", ""), os.environ.get("CONCLAVE_SMTP_PASSWORD", "")
    if tls not in ("starttls", "tls", "none"):
        raise RuntimeError("CONCLAVE_SMTP_TLS must be starttls, tls or none")
    context = ssl.create_default_context()
    if tls == "tls":
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=15, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=15)
    with server:
        if tls == "starttls":
            server.starttls(context=context)
        if user and tls != "none":
            server.login(user, password)
        server.send_message(msg)
