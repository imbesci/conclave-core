from __future__ import annotations

from html import escape

from session_svc.automation.jobs import periodic
from session_svc.notifications.preferences import public_url


def render_email(m: dict, unsubscribe: str, *, brief: bool = False) -> tuple[str, str]:
    """The same content twice, as plain text and as HTML that needs no images or styles from elsewhere."""
    settings = public_url("/notifications/settings")
    stop = "Stop the morning brief" if brief else "Stop notification emails"
    lines = [m["title"], ""]
    if m["body"]:
        lines += [m["body"], ""]
    for s in m.get("sections") or ([{"title": "", "items": m["items"]}] if m["items"] else []):
        lines += [s["title"]] if s["title"] else []
        lines += [f"- {i['title']}" + (f"\n  {i['link']}" if i["link"] else "") for i in s["items"]] + [""]
    lines += [
        f"Open Conclave: {m['link']}",
        "",
        f"{stop}: {unsubscribe}",
        f"Notification settings: {settings}",
    ]
    link = 'style="color:#1d4ed8;text-decoration:underline"'
    parts = [f'<h1 style="font-size:18px;line-height:1.35;margin:0 0 12px">{escape(m["title"])}</h1>']
    if m["body"]:
        parts.append(f'<p style="margin:0 0 16px;white-space:pre-wrap">{escape(m["body"])}</p>')
    for s in m.get("sections") or ([{"title": "", "items": m["items"]}] if m["items"] else []):
        if s["title"]:
            parts.append(f'<h2 style="font-size:14px;margin:18px 0 6px">{escape(s["title"])}</h2>')
        rows = "".join(
            f'<li style="margin:0 0 6px"><a href="{escape(i["link"])}" {link}>{escape(i["title"])}</a></li>'
            if i["link"]
            else f'<li style="margin:0 0 6px">{escape(i["title"])}</li>'
            for i in s["items"]
        )
        parts.append(f'<ul style="margin:0 0 12px;padding-left:20px">{rows}</ul>')
    parts.append(
        f'<p style="margin:20px 0"><a href="{escape(m["link"])}" style="background:#1d4ed8;color:#ffffff;padding:10px 16px;'
        f'border-radius:6px;text-decoration:none;display:inline-block">Open in Conclave</a></p>'
        f'<p style="margin:24px 0 0;font-size:12px;color:#52606d"><a href="{escape(unsubscribe)}" {link}>{stop}</a>'
        f' · <a href="{escape(settings)}" {link}>Notification settings</a></p>'
    )
    html = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f'<title>{escape(m["title"])}</title></head><body style="margin:0;padding:24px;font:15px/1.5 -apple-system,'
        'Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2933;background:#ffffff"><div style="max-width:560px;margin:0 auto">'
        + "".join(parts)
        + "</div></body></html>"
    )
    return "\n".join(lines) + "\n", html


@periodic("notification-prune", seconds=3600)
def prune(conn) -> int:
    conn.execute("delete from ephemeral_token where expires_at < now() - interval '1 day'")
    conn.execute("delete from replay_guard where expires_at < now()")
    conn.execute("delete from run_wake where kind = 'approval' and created_at < now() - interval '7 days'")
    return conn.execute("delete from notification where updated_at < now() - interval '90 days'").rowcount
