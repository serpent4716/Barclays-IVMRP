"""Slack, Teams webhook, and SMTP email notification channels with event rules and logging."""
import json
import smtplib
import urllib.request
from email.message import EmailMessage


def dispatch_notification(channel_cfg: dict, secret: str, event_type: str, title: str, message: str, metadata: dict | None = None) -> tuple[str, str | None]:
    """
    Sends a notification to Slack/Teams webhook or SMTP email if subscribed to `event_type`.
    Returns (status, error_or_none).
    """
    extra = channel_cfg.get('extra_config') or {}
    events = extra.get('events') or ['new_emergency', 'sla_breach', 'exception_pending', 'exception_expiring']
    if event_type not in events:
        return 'SKIPPED', None

    ctype = (channel_cfg.get('connector_type') or 'slack').lower()
    url = (channel_cfg.get('url') or '').strip()

    try:
        if ctype in ('slack', 'teams'):
            payload = {'text': f"[{event_type.upper()}] {title}\n{message}", 'metadata': metadata or {}}
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            with urllib.request.urlopen(req, timeout=10) as _:
                return 'SENT', None
        if ctype == 'smtp':
            host = extra.get('smtp_host') or url or 'localhost'
            port = int(extra.get('smtp_port') or 25)
            msg = EmailMessage()
            msg['Subject'] = f"[IVMRP {event_type.upper()}] {title}"
            msg['From'] = extra.get('from_addr') or 'ivmrp@example.com'
            msg['To'] = extra.get('to_addr') or 'secops@example.com'
            msg.set_content(message)
            with smtplib.SMTP(host, port, timeout=10) as s:
                if extra.get('username') and secret:
                    s.login(extra['username'], secret)
                s.send_message(msg)
            return 'SENT', None
        return 'FAILED', f'Unsupported channel type: {ctype}'
    except Exception as e:
        return 'FAILED', str(e)
