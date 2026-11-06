import logging
import smtplib
from email.message import EmailMessage

from .config import get_settings

logger = logging.getLogger("app.mail")
settings = get_settings()


def send(to: str, subject: str, body: str) -> None:
    message = EmailMessage()
    message["From"] = settings.mail_from
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            if settings.smtp_starttls:
                smtp.starttls()
            if settings.smtp_username:
                smtp.login(settings.smtp_username, settings.smtp_password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        # O corpo tem tokens, então só o tipo da falha vai para o log.
        logger.error("falha ao enviar e-mail: %s", type(exc).__name__)
