import os
import re
import secrets
import smtplib
import ssl
import sys

from dotenv import load_dotenv
from flask import Flask, current_app, flash, redirect, render_template, request, send_from_directory, url_for
from flask_mail import Connection, Mail, Message

load_dotenv()

# The python.org macOS build may have an empty CA bundle until its installer
# script is run. Use macOS's maintained system trust bundle when needed.
if sys.platform == "darwin":
    default_ca = ssl.get_default_verify_paths().cafile
    if (not default_ca or not os.path.isfile(default_ca)) and os.path.isfile("/etc/ssl/cert.pem"):
        os.environ.setdefault("SSL_CERT_FILE", "/etc/ssl/cert.pem")

app = Flask(__name__, template_folder=".")
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32)),
    MAIL_SERVER=os.environ.get("MAIL_SERVER", ""),
    MAIL_PORT=int(os.environ.get("MAIL_PORT", "587")),
    MAIL_USE_TLS=os.environ.get("MAIL_USE_TLS", "true").lower() == "true",
    MAIL_USE_SSL=os.environ.get("MAIL_USE_SSL", "false").lower() == "true",
    MAIL_USERNAME=os.environ.get("MAIL_USERNAME", ""),
    MAIL_PASSWORD=os.environ.get("MAIL_PASSWORD", ""),
    MAIL_DEFAULT_SENDER=os.environ.get("MAIL_DEFAULT_SENDER", ""),
    CONTACT_RECIPIENT=os.environ.get("CONTACT_RECIPIENT", ""),
    MAX_CONTENT_LENGTH=16 * 1024,
)

class VerifiedConnection(Connection):
    """Flask-Mail connection that verifies the SMTP server certificate."""

    def configure_host(self):
        tls_context = ssl.create_default_context()
        if self.mail.use_ssl:
            host = smtplib.SMTP_SSL(self.mail.server, self.mail.port, context=tls_context)
        else:
            host = smtplib.SMTP(self.mail.server, self.mail.port)

        host.set_debuglevel(int(self.mail.debug))
        if self.mail.use_tls:
            host.starttls(context=tls_context)
        if self.mail.username and self.mail.password:
            host.login(self.mail.username, self.mail.password)
        return host


class VerifiedMail(Mail):
    def connect(self):
        app_context = getattr(self, "app", None) or current_app
        return VerifiedConnection(app_context.extensions["mail"])


mail = VerifiedMail(app)
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/assets/images/<path:filename>")
def images(filename):
    return send_from_directory(os.path.join(app.root_path, "assets", "images"), filename)


@app.get("/css/<path:filename>")
def stylesheets(filename):
    return send_from_directory(os.path.join(app.root_path, "css"), filename)


@app.get("/js/<path:filename>")
def scripts(filename):
    return send_from_directory(os.path.join(app.root_path, "js"), filename)


@app.post("/contact")
def contact():
    # A hidden honeypot catches basic automated submissions.
    if request.form.get("website", "").strip():
        return redirect(url_for("home") + "#contact")

    name = request.form.get("name", "").strip()
    sender_email = request.form.get("email", "").strip()
    body = request.form.get("message", "").strip()
    if not name or len(name) > 120 or not EMAIL_PATTERN.fullmatch(sender_email) or len(sender_email) > 254 or not body or len(body) > 5000:
        flash("Проверьте имя, email и сообщение. Максимальная длина сообщения — 5000 символов.", "error")
        return redirect(url_for("home") + "#contact")

    recipient = app.config["CONTACT_RECIPIENT"]
    if not recipient or not app.config["MAIL_SERVER"] or not app.config["MAIL_DEFAULT_SENDER"]:
        app.logger.error("Mail is not configured; contact form message was not sent.")
        flash("Форма пока не настроена для отправки. Попробуйте связаться по email из подвала сайта.", "error")
        return redirect(url_for("home") + "#contact")

    try:
        owner_message = Message(
            subject=f"Сообщение с сайта от {name}",
            recipients=[recipient],
            reply_to=sender_email,
            body=f"Имя: {name}\nEmail: {sender_email}\n\nСообщение:\n{body}",
        )
        confirmation = Message(
            subject="Ваше сообщение получено",
            recipients=[sender_email],
            body=f"Здравствуйте, {name}!\n\nСпасибо за сообщение. Я получил его и отвечу вам по указанному адресу.\n\nВаше сообщение:\n{body}",
        )
        mail.send(owner_message)
        mail.send(confirmation)
    except Exception:
        app.logger.exception("Could not send contact form email.")
        flash("Не удалось отправить сообщение. Попробуйте позже или напишите напрямую.", "error")
        return redirect(url_for("home") + "#contact")

    flash("Сообщение отправлено. Копия также направлена на вашу почту.", "success")
    return redirect(url_for("home") + "#contact")


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")
