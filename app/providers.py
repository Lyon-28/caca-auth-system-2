import base64
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import smtplib
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import quote

import httpx
from dotenv import dotenv_values
from PIL import Image, ImageOps

from app.config import settings
from app.db import cache
from app.logs import log_event
from app.schemas import AppError
from app.security import device_name

try:
    from user_agents import parse as parse_user_agent
except Exception:
    parse_user_agent = None

try:
    from ua_parser import user_agent_parser
except Exception:
    user_agent_parser = None

try:
    from device_detector import DeviceDetector
except Exception:
    DeviceDetector = None

logger = logging.getLogger("caca.providers")

_ENV = {**{key: value for key, value in dotenv_values(".env").items() if value is not None}, **os.environ}


def env(key: str, default: str = "") -> str:
    value = _ENV.get(key)
    if value is None or value == "":
        return default
    return value


TIMEOUT = float(env("PROVIDER_TIMEOUT_SECONDS", "8"))
CIRCUIT_THRESHOLD = int(env("CIRCUIT_FAILURE_THRESHOLD", "3"))
CIRCUIT_SECONDS = int(env("CIRCUIT_OPEN_SECONDS", "300"))
CIRCUIT_WINDOW = 120
UA_HEADERS = {"User-Agent": env("HTTP_USER_AGENT", "caca-auth/1.0")}

client = httpx.Client(timeout=httpx.Timeout(TIMEOUT, connect=4.0), follow_redirects=False)

DEFAULT_ORDERS = {
    "email": [
        "postmark",
        "resend",
        "brevo",
        "mailjet",
        "smtp_gmail",
        "mailgun",
        "sendgrid",
        "gmail_api",
        "firebase",
        "supabase",
        "ntfy",
        "gotify",
        "apprise",
        "ui_alert",
    ],
    "sms": [
        "zenziva",
        "twilio",
        "vonage",
        "termii",
        "fonnte",
        "wablas",
        "messagebird",
        "firebase",
        "supabase",
        "telegram",
        "meta",
        "ntfy",
        "gotify",
        "apprise",
        "textbee",
        "ui_alert",
    ],
    "whatsapp": ["meta", "sidecar", "neonize", "gateway"],
    "storage": ["r2", "s3", "supabase_storage", "imagekit", "imgbb", "github", "local"],
    "geoip": ["ipapi_co", "ip_api", "ipgeolocation", "ipwho_is"],
    "geocoding": ["nominatim", "photon", "maps_co"],
    "device": ["user_agents", "ua_parser", "device_detector", "fiftyone", "builtin"],
}

ALIASES = {"gateway": ["fonnte", "wablas"]}


class ProviderError(Exception):
    pass


class SkipProvider(Exception):
    pass


class AllProvidersFailed(Exception):
    def __init__(self, kind: str, attempts: list):
        super().__init__(f"all providers failed for {kind}")
        self.kind = kind
        self.attempts = attempts


@dataclass
class Message:
    kind: str
    to: str
    text: str = ""
    subject: str = ""
    html: str = ""
    code: str | None = None
    purpose: str = "generic"
    locale: str = "id"
    meta: dict = field(default_factory=dict)
    tenant_options: dict = field(default_factory=dict)
    allow_ui_alert: bool = False


@dataclass
class Delivery:
    provider: str
    channel: str
    ui_alert: bool


def http(method: str, url: str, **kwargs):
    try:
        response = client.request(method, url, **kwargs)
    except httpx.HTTPError as exc:
        raise ProviderError(type(exc).__name__) from exc
    if response.status_code >= 400:
        raise ProviderError(f"http_{response.status_code}")
    return response


def clean(payload: dict) -> dict:
    return {key: value for key, value in payload.items() if value not in (None, "")}


def plus(number: str) -> str:
    return number if number.startswith("+") else "+" + number


def app_title() -> str:
    return env("APP_DISPLAY_NAME", "Caca Auth")


def sender_parts() -> tuple[str, str]:
    name, address = parseaddr(env("EMAIL_FROM"))
    return name or app_title(), address


def build_mime(msg: Message, sender: str) -> EmailMessage:
    message = EmailMessage()
    message["Subject"] = msg.subject
    message["From"] = sender
    message["To"] = msg.to
    message.set_content(msg.text)
    if msg.html:
        message.add_alternative(msg.html, subtype="html")
    return message


def daily_limit() -> int:
    return int(env("WA_NUMBER_DAILY_LIMIT", "250"))


def pick_from_pool(group: str, candidates: list[str], limit: int) -> str | None:
    if not candidates:
        return None
    start = cache.incr(f"rr:{group}") % len(candidates)
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    for step in range(len(candidates)):
        candidate = candidates[(start + step) % len(candidates)]
        if limit <= 0:
            return candidate
        key = f"wa:daily:{group}:{candidate}:{day}"
        used = cache.get(key)
        if used is None or int(used) < limit:
            cache.incr(key, ex=90000)
            return candidate
    return None


class Provider:
    name = ""
    kinds = ()
    required = ()
    virtual = False

    def available(self) -> bool:
        return all(env(key) for key in self.required)

    def accepts(self, msg: Message) -> bool:
        return True

    def send(self, msg: Message):
        raise ProviderError("unsupported")


class HttpProvider(Provider):
    def build(self, msg: Message) -> dict:
        raise NotImplementedError

    def check(self, response) -> None:
        return None

    def send(self, msg: Message):
        spec = self.build(msg)
        method = spec.pop("method", "POST")
        url = spec.pop("url")
        response = http(method, url, **spec)
        self.check(response)


def json_body(response) -> dict:
    try:
        body = response.json()
    except ValueError as exc:
        raise ProviderError("bad_response") from exc
    return body if isinstance(body, dict) else {}


class Postmark(HttpProvider):
    name = "postmark"
    kinds = ("email",)
    required = ("POSTMARK_API_KEY", "EMAIL_FROM")

    def build(self, msg):
        return {
            "url": "https://api.postmarkapp.com/email",
            "headers": {"X-Postmark-Server-Token": env("POSTMARK_API_KEY"), "Accept": "application/json"},
            "json": clean(
                {
                    "From": env("EMAIL_FROM"),
                    "To": msg.to,
                    "Subject": msg.subject,
                    "TextBody": msg.text,
                    "HtmlBody": msg.html,
                    "MessageStream": env("POSTMARK_STREAM", "outbound"),
                }
            ),
        }


class Resend(HttpProvider):
    name = "resend"
    kinds = ("email",)
    required = ("RESEND_API_KEY", "EMAIL_FROM")

    def build(self, msg):
        return {
            "url": "https://api.resend.com/emails",
            "headers": {"Authorization": f"Bearer {env('RESEND_API_KEY')}"},
            "json": clean(
                {"from": env("EMAIL_FROM"), "to": [msg.to], "subject": msg.subject, "text": msg.text, "html": msg.html}
            ),
        }


class Brevo(HttpProvider):
    name = "brevo"
    kinds = ("email",)
    required = ("BREVO_API_KEY", "EMAIL_FROM")

    def build(self, msg):
        name, address = sender_parts()
        return {
            "url": "https://api.brevo.com/v3/smtp/email",
            "headers": {"api-key": env("BREVO_API_KEY"), "accept": "application/json"},
            "json": clean(
                {
                    "sender": {"name": name, "email": address},
                    "to": [{"email": msg.to}],
                    "subject": msg.subject,
                    "textContent": msg.text,
                    "htmlContent": msg.html,
                }
            ),
        }


class Mailjet(HttpProvider):
    name = "mailjet"
    kinds = ("email",)
    required = ("MAILJET_API_KEY", "MAILJET_API_SECRET", "EMAIL_FROM")

    def build(self, msg):
        name, address = sender_parts()
        return {
            "url": "https://api.mailjet.com/v3.1/send",
            "auth": (env("MAILJET_API_KEY"), env("MAILJET_API_SECRET")),
            "json": {
                "Messages": [
                    {
                        "From": {"Email": address, "Name": name},
                        "To": [{"Email": msg.to}],
                        "Subject": msg.subject,
                        "TextPart": msg.text,
                        "HTMLPart": msg.html or msg.text,
                    }
                ]
            },
        }


class SmtpGmail(Provider):
    name = "smtp_gmail"
    kinds = ("email",)
    required = ("GMAIL_SMTP_USER", "GMAIL_SMTP_PASSWORD")

    def send(self, msg):
        message = build_mime(msg, env("EMAIL_FROM") or env("GMAIL_SMTP_USER"))
        try:
            with smtplib.SMTP_SSL(
                env("GMAIL_SMTP_HOST", "smtp.gmail.com"), int(env("GMAIL_SMTP_PORT", "465")), timeout=TIMEOUT
            ) as server:
                server.login(env("GMAIL_SMTP_USER"), env("GMAIL_SMTP_PASSWORD"))
                server.send_message(message)
        except (smtplib.SMTPException, OSError) as exc:
            raise ProviderError(type(exc).__name__) from exc


class Mailgun(HttpProvider):
    name = "mailgun"
    kinds = ("email",)
    required = ("MAILGUN_API_KEY", "MAILGUN_DOMAIN", "EMAIL_FROM")

    def build(self, msg):
        base = env("MAILGUN_BASE_URL", "https://api.mailgun.net").rstrip("/")
        return {
            "url": f"{base}/v3/{env('MAILGUN_DOMAIN')}/messages",
            "auth": ("api", env("MAILGUN_API_KEY")),
            "data": clean(
                {"from": env("EMAIL_FROM"), "to": msg.to, "subject": msg.subject, "text": msg.text, "html": msg.html}
            ),
        }


class SendGrid(HttpProvider):
    name = "sendgrid"
    kinds = ("email",)
    required = ("SENDGRID_API_KEY", "EMAIL_FROM")

    def build(self, msg):
        name, address = sender_parts()
        content = [{"type": "text/plain", "value": msg.text or " "}]
        if msg.html:
            content.append({"type": "text/html", "value": msg.html})
        return {
            "url": "https://api.sendgrid.com/v3/mail/send",
            "headers": {"Authorization": f"Bearer {env('SENDGRID_API_KEY')}"},
            "json": {
                "personalizations": [{"to": [{"email": msg.to}]}],
                "from": {"email": address, "name": name},
                "subject": msg.subject,
                "content": content,
            },
        }


class GmailApi(Provider):
    name = "gmail_api"
    kinds = ("email",)
    required = ("GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET", "GMAIL_REFRESH_TOKEN")

    def access_token(self) -> str:
        cached = cache.get("gmail:access_token")
        if cached:
            return cached
        body = json_body(
            http(
                "POST",
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": env("GMAIL_CLIENT_ID"),
                    "client_secret": env("GMAIL_CLIENT_SECRET"),
                    "refresh_token": env("GMAIL_REFRESH_TOKEN"),
                    "grant_type": "refresh_token",
                },
            )
        )
        token = body.get("access_token")
        if not token:
            raise ProviderError("no_token")
        cache.set("gmail:access_token", token, ex=max(int(body.get("expires_in", 3600)) - 120, 60))
        return token

    def send(self, msg):
        sender = env("EMAIL_FROM") or env("GMAIL_SMTP_USER") or "me"
        raw = base64.urlsafe_b64encode(build_mime(msg, sender).as_bytes()).decode("ascii")
        http(
            "POST",
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            headers={"Authorization": f"Bearer {self.access_token()}"},
            json={"raw": raw},
        )


def firestore_string(value: str) -> dict:
    return {"stringValue": value}


class Firebase(HttpProvider):
    name = "firebase"
    kinds = ("email", "sms")
    required = ("FIREBASE_PROJECT_ID", "FIREBASE_API_KEY")

    def build(self, msg):
        if msg.kind == "email":
            collection = env("FIREBASE_MAIL_COLLECTION", "mail")
            fields = {
                "to": firestore_string(msg.to),
                "message": {
                    "mapValue": {
                        "fields": {
                            "subject": firestore_string(msg.subject),
                            "text": firestore_string(msg.text),
                            "html": firestore_string(msg.html or msg.text),
                        }
                    }
                },
            }
        else:
            collection = env("FIREBASE_SMS_COLLECTION", "sms")
            fields = {"to": firestore_string(plus(msg.to)), "body": firestore_string(msg.text)}
        headers = {}
        if env("FIREBASE_ACCESS_TOKEN"):
            headers["Authorization"] = f"Bearer {env('FIREBASE_ACCESS_TOKEN')}"
        project = env("FIREBASE_PROJECT_ID")
        return {
            "url": f"https://firestore.googleapis.com/v1/projects/{project}/databases/(default)/documents/{collection}",
            "params": {"key": env("FIREBASE_API_KEY")},
            "headers": headers,
            "json": {"fields": fields},
        }


class Supabase(HttpProvider):
    name = "supabase"
    kinds = ("email", "sms")
    required = ("SUPABASE_URL", "SUPABASE_SERVICE_KEY")

    def build(self, msg):
        key = env("SUPABASE_SERVICE_KEY")
        recipient = msg.to if msg.kind == "email" else plus(msg.to)
        return {
            "url": f"{env('SUPABASE_URL').rstrip('/')}/rest/v1/{env('SUPABASE_OUTBOX_TABLE', 'outbox')}",
            "headers": {"apikey": key, "Authorization": f"Bearer {key}", "Prefer": "return=minimal"},
            "json": clean(
                {"channel": msg.kind, "recipient": recipient, "subject": msg.subject, "body": msg.text, "html": msg.html}
            ),
        }


class Ntfy(HttpProvider):
    name = "ntfy"
    kinds = ("email", "sms")
    required = ("NTFY_URL",)

    def build(self, msg):
        topic = env("NTFY_TOPIC_PREFIX", "caca-") + hashlib.sha256(msg.to.encode("utf-8")).hexdigest()[:20]
        headers = {"Title": (msg.subject or app_title()).encode("utf-8").decode("latin-1", "ignore")}
        if env("NTFY_TOKEN"):
            headers["Authorization"] = f"Bearer {env('NTFY_TOKEN')}"
        return {
            "url": f"{env('NTFY_URL').rstrip('/')}/{topic}",
            "headers": headers,
            "content": msg.text.encode("utf-8"),
        }


class Gotify(HttpProvider):
    name = "gotify"
    kinds = ("email", "sms")
    required = ("GOTIFY_URL", "GOTIFY_TOKEN")

    def build(self, msg):
        return {
            "url": f"{env('GOTIFY_URL').rstrip('/')}/message",
            "params": {"token": env("GOTIFY_TOKEN")},
            "json": {"title": msg.subject or app_title(), "message": msg.text, "priority": 5},
        }


class Apprise(HttpProvider):
    name = "apprise"
    kinds = ("email", "sms")

    def available(self):
        return bool(env("APPRISE_URL") and (env("APPRISE_KEY") or env("APPRISE_TARGET_TEMPLATE")))

    def build(self, msg):
        base = env("APPRISE_URL").rstrip("/")
        payload = {"title": msg.subject or app_title(), "body": msg.text, "type": "info"}
        template = env("APPRISE_TARGET_TEMPLATE")
        if template:
            try:
                payload["urls"] = template.format(to=msg.to)
            except (KeyError, IndexError, ValueError) as exc:
                raise ProviderError("bad_template") from exc
            return {"url": f"{base}/notify", "json": payload}
        return {"url": f"{base}/notify/{env('APPRISE_KEY')}", "json": payload}


class Zenziva(HttpProvider):
    name = "zenziva"
    kinds = ("sms",)
    required = ("ZENZIVA_USERKEY", "ZENZIVA_PASSKEY")

    def build(self, msg):
        return {
            "url": "https://console.zenziva.net/reguler/api/sendsms/",
            "data": {
                "userkey": env("ZENZIVA_USERKEY"),
                "passkey": env("ZENZIVA_PASSKEY"),
                "to": msg.to,
                "message": msg.text,
            },
        }

    def check(self, response):
        if str(json_body(response).get("status")) != "1":
            raise ProviderError("rejected")


class Twilio(HttpProvider):
    name = "twilio"
    kinds = ("sms",)
    required = ("TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM")

    def build(self, msg):
        sid = env("TWILIO_ACCOUNT_SID")
        return {
            "url": f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            "auth": (sid, env("TWILIO_AUTH_TOKEN")),
            "data": {"To": plus(msg.to), "From": env("TWILIO_FROM"), "Body": msg.text},
        }


class Vonage(HttpProvider):
    name = "vonage"
    kinds = ("sms",)
    required = ("VONAGE_API_KEY", "VONAGE_API_SECRET", "VONAGE_FROM")

    def build(self, msg):
        return {
            "url": "https://rest.nexmo.com/sms/json",
            "data": {
                "api_key": env("VONAGE_API_KEY"),
                "api_secret": env("VONAGE_API_SECRET"),
                "to": msg.to.lstrip("+"),
                "from": env("VONAGE_FROM"),
                "text": msg.text,
            },
        }

    def check(self, response):
        messages = json_body(response).get("messages") or [{}]
        if str(messages[0].get("status")) != "0":
            raise ProviderError("rejected")


class Termii(HttpProvider):
    name = "termii"
    kinds = ("sms",)
    required = ("TERMII_API_KEY", "TERMII_SENDER_ID")

    def build(self, msg):
        return {
            "url": "https://api.ng.termii.com/api/sms/send",
            "json": {
                "to": msg.to.lstrip("+"),
                "from": env("TERMII_SENDER_ID"),
                "sms": msg.text,
                "type": "plain",
                "channel": "generic",
                "api_key": env("TERMII_API_KEY"),
            },
        }


class Fonnte(HttpProvider):
    name = "fonnte"
    kinds = ("sms", "whatsapp")
    required = ("FONNTE_TOKEN",)

    def build(self, msg):
        return {
            "url": "https://api.fonnte.com/send",
            "headers": {"Authorization": env("FONNTE_TOKEN")},
            "data": {"target": msg.to, "message": msg.text, "countryCode": "62"},
        }

    def check(self, response):
        if json_body(response).get("status") is not True:
            raise ProviderError("rejected")


class Wablas(HttpProvider):
    name = "wablas"
    kinds = ("sms", "whatsapp")
    required = ("WABLAS_BASE_URL", "WABLAS_TOKEN")

    def build(self, msg):
        token = env("WABLAS_TOKEN")
        if env("WABLAS_SECRET"):
            token = f"{token}.{env('WABLAS_SECRET')}"
        return {
            "url": f"{env('WABLAS_BASE_URL').rstrip('/')}/api/send-message",
            "headers": {"Authorization": token},
            "data": {"phone": msg.to, "message": msg.text},
        }

    def check(self, response):
        if json_body(response).get("status") is not True:
            raise ProviderError("rejected")


class MessageBird(HttpProvider):
    name = "messagebird"
    kinds = ("sms",)
    required = ("MESSAGEBIRD_API_KEY", "MESSAGEBIRD_ORIGINATOR")

    def build(self, msg):
        return {
            "url": "https://rest.messagebird.com/messages",
            "headers": {"Authorization": f"AccessKey {env('MESSAGEBIRD_API_KEY')}"},
            "json": {"originator": env("MESSAGEBIRD_ORIGINATOR"), "recipients": [msg.to.lstrip("+")], "body": msg.text},
        }


class TelegramBot(HttpProvider):
    name = "telegram"
    kinds = ("sms",)
    required = ("TELEGRAM_BOT_TOKEN",)

    def accepts(self, msg):
        return bool(msg.meta.get("telegram_chat_id"))

    def build(self, msg):
        return {
            "url": f"https://api.telegram.org/bot{env('TELEGRAM_BOT_TOKEN')}/sendMessage",
            "json": {"chat_id": msg.meta["telegram_chat_id"], "text": msg.text},
        }


class TextBee(HttpProvider):
    name = "textbee"
    kinds = ("sms",)
    required = ("TEXTBEE_API_KEY", "TEXTBEE_DEVICE_ID")

    def build(self, msg):
        device = env("TEXTBEE_DEVICE_ID")
        return {
            "url": f"https://api.textbee.dev/api/v1/gateway/devices/{device}/send-sms",
            "headers": {"x-api-key": env("TEXTBEE_API_KEY")},
            "json": {"recipients": [plus(msg.to)], "message": msg.text},
        }


class MetaWhatsApp(Provider):
    name = "meta"
    kinds = ("whatsapp", "sms")
    required = ("META_WA_TOKEN",)

    def available(self):
        return bool(env("META_WA_TOKEN") and (env("META_WA_PHONE_IDS") or env("META_WA_PHONE_ID")))

    def numbers(self, msg: Message) -> list[str]:
        pool = msg.tenant_options.get("wa_pool") or {}
        if pool.get("mode") == "dedicated" and pool.get("meta"):
            return [str(item) for item in pool["meta"]]
        raw = env("META_WA_PHONE_IDS") or env("META_WA_PHONE_ID")
        return [item.strip() for item in raw.split(",") if item.strip()]

    def payload(self, msg: Message) -> dict:
        if msg.code and env("META_WA_TEMPLATE_NAME"):
            components = [{"type": "body", "parameters": [{"type": "text", "text": msg.code}]}]
            if env("META_WA_TEMPLATE_BUTTON", "true").lower() == "true":
                components.append(
                    {
                        "type": "button",
                        "sub_type": "url",
                        "index": "0",
                        "parameters": [{"type": "text", "text": msg.code}],
                    }
                )
            return {
                "messaging_product": "whatsapp",
                "to": msg.to,
                "type": "template",
                "template": {
                    "name": env("META_WA_TEMPLATE_NAME"),
                    "language": {"code": env("META_WA_TEMPLATE_LANG", "id")},
                    "components": components,
                },
            }
        return {"messaging_product": "whatsapp", "to": msg.to, "type": "text", "text": {"body": msg.text}}

    def send(self, msg):
        candidates = [item for item in self.numbers(msg) if not cache.exists(f"wa:blocked:meta:{item}")]
        number = pick_from_pool("meta", candidates, daily_limit())
        if number is None:
            raise ProviderError("pool_exhausted")
        version = env("META_WA_API_VERSION", "v21.0")
        try:
            http(
                "POST",
                f"https://graph.facebook.com/{version}/{number}/messages",
                headers={"Authorization": f"Bearer {env('META_WA_TOKEN')}"},
                json=self.payload(msg),
            )
        except ProviderError as exc:
            if str(exc) in ("http_401", "http_403"):
                cache.set(f"wa:blocked:meta:{number}", "1", ex=600)
            raise


class Sidecar(Provider):
    name = "sidecar"
    kinds = ("whatsapp",)

    def available(self):
        return bool(settings.wa_sidecar_url and settings.wa_sidecar_token)

    def headers(self) -> dict:
        return {"Authorization": f"Bearer {settings.wa_sidecar_token}"}

    def sessions(self, fresh: bool = False) -> list[dict]:
        if not fresh:
            cached = cache.get("wa:sessions")
            if cached:
                return json.loads(cached)
        body = http("GET", f"{settings.wa_sidecar_url.rstrip('/')}/sessions", headers=self.headers()).json()
        items = body.get("sessions", []) if isinstance(body, dict) else body
        items = [item for item in items if isinstance(item, dict) and item.get("id")]
        cache.set("wa:sessions", json.dumps(items), ex=30)
        return items

    def send(self, msg):
        sessions = self.sessions()
        pool = msg.tenant_options.get("wa_pool") or {}
        if pool.get("mode") == "dedicated" and pool.get("sidecar"):
            wanted = {str(item) for item in pool["sidecar"]}
            usable = [item for item in sessions if str(item["id"]) in wanted]
        else:
            usable = [item for item in sessions if not item.get("tenant_id")]
        ids = [
            str(item["id"])
            for item in usable
            if item.get("status") == "healthy" and not cache.exists(f"wa:blocked:sidecar:{item['id']}")
        ]
        session = pick_from_pool("sidecar", ids, daily_limit())
        if session is None:
            raise ProviderError("pool_exhausted")
        try:
            http(
                "POST",
                f"{settings.wa_sidecar_url.rstrip('/')}/send",
                headers=self.headers(),
                json={"session": session, "to": msg.to, "text": msg.text},
            )
        except ProviderError:
            cache.set(f"wa:blocked:sidecar:{session}", "1", ex=120)
            raise


class Neonize(HttpProvider):
    name = "neonize"
    kinds = ("whatsapp",)
    required = ("NEONIZE_URL", "NEONIZE_TOKEN")

    def build(self, msg):
        return {
            "url": f"{env('NEONIZE_URL').rstrip('/')}/send",
            "headers": {"Authorization": f"Bearer {env('NEONIZE_TOKEN')}"},
            "json": {"to": msg.to, "text": msg.text},
        }


class UiAlert(Provider):
    name = "ui_alert"
    kinds = ("email", "sms")
    virtual = True

    def available(self):
        return True


def sigv4_headers(method, host, path, region, access_key, secret_key, payload, content_type) -> dict:
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    day = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()
    signed_map = {
        "content-type": content_type,
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": stamp,
    }
    names = sorted(signed_map)
    canonical_headers = "".join(f"{name}:{signed_map[name]}\n" for name in names)
    signed = ";".join(names)
    canonical = "\n".join([method, path, "", canonical_headers, signed, payload_hash])
    scope = f"{day}/{region}/s3/aws4_request"
    to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest()]
    )
    key = ("AWS4" + secret_key).encode("utf-8")
    for part in (day, region, "s3", "aws4_request"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "Content-Type": content_type,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": stamp,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={signature}"
        ),
    }


class StorageProvider(Provider):
    kinds = ("storage",)

    def put(self, key: str, data: bytes, content_type: str, purpose: str) -> dict:
        raise NotImplementedError

    def delete(self, key: str, ref: dict) -> bool:
        return False


class S3Compatible(StorageProvider):
    def target(self, key: str) -> tuple[str, str]:
        raise NotImplementedError

    def credentials(self) -> tuple[str, str]:
        raise NotImplementedError

    def region_name(self) -> str:
        return "auto"

    def public_url(self, key: str) -> str:
        raise NotImplementedError

    def put(self, key, data, content_type, purpose):
        host, path = self.target(key)
        access, secret = self.credentials()
        headers = sigv4_headers("PUT", host, path, self.region_name(), access, secret, data, content_type)
        http("PUT", f"https://{host}{path}", content=data, headers=headers)
        return {"url": self.public_url(key), "ref": {}}

    def delete(self, key, ref):
        host, path = self.target(key)
        access, secret = self.credentials()
        headers = sigv4_headers(
            "DELETE", host, path, self.region_name(), access, secret, b"", "application/octet-stream"
        )
        http("DELETE", f"https://{host}{path}", headers=headers)
        return True


class CloudflareR2(S3Compatible):
    name = "r2"
    required = ("R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET", "R2_PUBLIC_URL")

    def target(self, key):
        return f"{env('R2_ACCOUNT_ID')}.r2.cloudflarestorage.com", quote(f"/{env('R2_BUCKET')}/{key}", safe="/-_.~")

    def credentials(self):
        return env("R2_ACCESS_KEY_ID"), env("R2_SECRET_ACCESS_KEY")

    def public_url(self, key):
        return f"{env('R2_PUBLIC_URL').rstrip('/')}/{key}"


class AwsS3(S3Compatible):
    name = "s3"
    required = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_S3_BUCKET", "AWS_REGION")

    def region_name(self):
        return env("AWS_REGION")

    def target(self, key):
        host = f"{env('AWS_S3_BUCKET')}.s3.{env('AWS_REGION')}.amazonaws.com"
        return host, quote(f"/{key}", safe="/-_.~")

    def credentials(self):
        return env("AWS_ACCESS_KEY_ID"), env("AWS_SECRET_ACCESS_KEY")

    def public_url(self, key):
        base = env("AWS_S3_PUBLIC_URL")
        if base:
            return f"{base.rstrip('/')}/{key}"
        return f"https://{self.target(key)[0]}/{key}"


class SupabaseStorage(StorageProvider):
    name = "supabase_storage"
    required = ("SUPABASE_URL", "SUPABASE_SERVICE_KEY", "SUPABASE_STORAGE_BUCKET")

    def headers(self) -> dict:
        key = env("SUPABASE_SERVICE_KEY")
        return {"apikey": key, "Authorization": f"Bearer {key}"}

    def base(self) -> str:
        return env("SUPABASE_URL").rstrip("/")

    def put(self, key, data, content_type, purpose):
        bucket = env("SUPABASE_STORAGE_BUCKET")
        http(
            "POST",
            f"{self.base()}/storage/v1/object/{bucket}/{quote(key)}",
            headers={**self.headers(), "Content-Type": content_type, "x-upsert": "true"},
            content=data,
        )
        return {"url": f"{self.base()}/storage/v1/object/public/{bucket}/{key}", "ref": {}}

    def delete(self, key, ref):
        http("DELETE", f"{self.base()}/storage/v1/object/{env('SUPABASE_STORAGE_BUCKET')}/{quote(key)}", headers=self.headers())
        return True


class ImageKit(StorageProvider):
    name = "imagekit"
    required = ("IMAGEKIT_PRIVATE_KEY",)

    def put(self, key, data, content_type, purpose):
        folder, _, filename = key.rpartition("/")
        body = json_body(
            http(
                "POST",
                "https://upload.imagekit.io/api/v1/files/upload",
                auth=(env("IMAGEKIT_PRIVATE_KEY"), ""),
                data=clean({"fileName": filename, "folder": "/" + folder if folder else "", "useUniqueFileName": "false"}),
                files={"file": (filename, data, content_type)},
            )
        )
        if not body.get("url"):
            raise ProviderError("no_url")
        return {"url": body["url"], "ref": {"file_id": body.get("fileId")}}

    def delete(self, key, ref):
        file_id = ref.get("file_id")
        if not file_id:
            return False
        http("DELETE", f"https://api.imagekit.io/v1/files/{file_id}", auth=(env("IMAGEKIT_PRIVATE_KEY"), ""))
        return True


class ImgBB(StorageProvider):
    name = "imgbb"
    required = ("IMGBB_API_KEY",)

    def put(self, key, data, content_type, purpose):
        if not content_type.startswith("image/"):
            raise SkipProvider()
        body = json_body(
            http(
                "POST",
                "https://api.imgbb.com/1/upload",
                params={"key": env("IMGBB_API_KEY")},
                data={"image": base64.b64encode(data).decode("ascii"), "name": key.rsplit("/", 1)[-1]},
            )
        )
        url = (body.get("data") or {}).get("url")
        if not url:
            raise ProviderError("no_url")
        return {"url": url, "ref": {}}


class GithubStorage(StorageProvider):
    name = "github"
    required = ("GITHUB_STORAGE_TOKEN", "GITHUB_STORAGE_REPO")

    def headers(self) -> dict:
        return {
            "Authorization": f"Bearer {env('GITHUB_STORAGE_TOKEN')}",
            "Accept": "application/vnd.github+json",
            "User-Agent": UA_HEADERS["User-Agent"],
        }

    def path_for(self, key: str) -> str:
        return f"{env('GITHUB_STORAGE_PREFIX', 'uploads').strip('/')}/{key}"

    def put(self, key, data, content_type, purpose):
        repo = env("GITHUB_STORAGE_REPO")
        branch = env("GITHUB_STORAGE_BRANCH", "main")
        path = self.path_for(key)
        body = json_body(
            http(
                "PUT",
                f"https://api.github.com/repos/{repo}/contents/{quote(path)}",
                headers=self.headers(),
                json={"message": "upload", "content": base64.b64encode(data).decode("ascii"), "branch": branch},
            )
        )
        sha = (body.get("content") or {}).get("sha")
        return {"url": f"https://raw.githubusercontent.com/{repo}/{branch}/{path}", "ref": {"sha": sha, "path": path}}

    def delete(self, key, ref):
        sha = ref.get("sha")
        if not sha:
            return False
        path = ref.get("path") or self.path_for(key)
        http(
            "DELETE",
            f"https://api.github.com/repos/{env('GITHUB_STORAGE_REPO')}/contents/{quote(path)}",
            headers=self.headers(),
            json={"message": "remove", "sha": sha, "branch": env("GITHUB_STORAGE_BRANCH", "main")},
        )
        return True


class LocalStorage(StorageProvider):
    name = "local"

    def available(self):
        return True

    def root(self) -> Path:
        return Path(env("LOCAL_STORAGE_DIR", "uploads")).resolve()

    def resolve(self, key: str) -> Path:
        target = (self.root() / key).resolve()
        if self.root() not in target.parents:
            raise ProviderError("bad_key")
        return target

    def put(self, key, data, content_type, purpose):
        if settings.app_env == "production" and purpose == "avatar":
            raise SkipProvider()
        target = self.resolve(key)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        except OSError as exc:
            raise ProviderError(type(exc).__name__) from exc
        return {"url": f"{settings.app_base_url.rstrip('/')}/files/{key}", "ref": {}}

    def delete(self, key, ref):
        try:
            self.resolve(key).unlink(missing_ok=True)
        except OSError:
            return False
        return True


def to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def geo_result(ip, country, code, region, city, latitude, longitude, timezone_name) -> dict:
    return {
        "ip": ip,
        "country": country,
        "country_code": code,
        "region": region,
        "city": city,
        "latitude": to_float(latitude),
        "longitude": to_float(longitude),
        "timezone": timezone_name,
    }


class GeoIpProvider(Provider):
    kinds = ("geoip",)

    def lookup(self, ip: str) -> dict:
        raise NotImplementedError


class IpapiCo(GeoIpProvider):
    name = "ipapi_co"

    def available(self):
        return True

    def lookup(self, ip):
        params = {"key": env("IPAPI_CO_KEY")} if env("IPAPI_CO_KEY") else None
        body = json_body(http("GET", f"https://ipapi.co/{ip}/json/", headers=UA_HEADERS, params=params))
        if body.get("error"):
            raise ProviderError("rejected")
        return geo_result(
            ip,
            body.get("country_name"),
            body.get("country_code"),
            body.get("region"),
            body.get("city"),
            body.get("latitude"),
            body.get("longitude"),
            body.get("timezone"),
        )


class IpApi(GeoIpProvider):
    name = "ip_api"

    def available(self):
        return True

    def lookup(self, ip):
        fields = "status,country,countryCode,regionName,city,lat,lon,timezone"
        if env("IP_API_KEY"):
            response = http("GET", f"https://pro.ip-api.com/json/{ip}", params={"key": env("IP_API_KEY"), "fields": fields})
        else:
            response = http("GET", f"http://ip-api.com/json/{ip}", params={"fields": fields})
        body = json_body(response)
        if body.get("status") != "success":
            raise ProviderError("rejected")
        return geo_result(
            ip,
            body.get("country"),
            body.get("countryCode"),
            body.get("regionName"),
            body.get("city"),
            body.get("lat"),
            body.get("lon"),
            body.get("timezone"),
        )


class IpGeolocation(GeoIpProvider):
    name = "ipgeolocation"
    required = ("IPGEOLOCATION_API_KEY",)

    def lookup(self, ip):
        body = json_body(
            http("GET", "https://api.ipgeolocation.io/ipgeo", params={"apiKey": env("IPGEOLOCATION_API_KEY"), "ip": ip})
        )
        zone = body.get("time_zone")
        return geo_result(
            ip,
            body.get("country_name"),
            body.get("country_code2"),
            body.get("state_prov"),
            body.get("city"),
            body.get("latitude"),
            body.get("longitude"),
            zone.get("name") if isinstance(zone, dict) else None,
        )


class IpWhoIs(GeoIpProvider):
    name = "ipwho_is"

    def available(self):
        return True

    def lookup(self, ip):
        body = json_body(http("GET", f"https://ipwho.is/{ip}"))
        if body.get("success") is False:
            raise ProviderError("rejected")
        zone = body.get("timezone")
        return geo_result(
            ip,
            body.get("country"),
            body.get("country_code"),
            body.get("region"),
            body.get("city"),
            body.get("latitude"),
            body.get("longitude"),
            zone.get("id") if isinstance(zone, dict) else None,
        )


def place_result(display_name, latitude, longitude, city=None, country=None, country_code=None) -> dict:
    return {
        "display_name": display_name,
        "latitude": to_float(latitude),
        "longitude": to_float(longitude),
        "city": city,
        "country": country,
        "country_code": country_code,
    }


class GeocodingProvider(Provider):
    kinds = ("geocoding",)

    def geocode(self, query: str) -> dict:
        raise NotImplementedError

    def reverse(self, latitude: float, longitude: float) -> dict:
        raise NotImplementedError


class Nominatim(GeocodingProvider):
    name = "nominatim"

    def available(self):
        return True

    def base(self) -> str:
        return env("NOMINATIM_URL", "https://nominatim.openstreetmap.org").rstrip("/")

    def parse(self, item: dict) -> dict:
        address = item.get("address") or {}
        city = address.get("city") or address.get("town") or address.get("village") or address.get("county")
        code = address.get("country_code")
        return place_result(
            item.get("display_name"), item.get("lat"), item.get("lon"), city, address.get("country"), code.upper() if code else None
        )

    def geocode(self, query):
        body = http(
            "GET",
            f"{self.base()}/search",
            params={"q": query, "format": "jsonv2", "limit": 1, "addressdetails": 1},
            headers=UA_HEADERS,
        ).json()
        if not body:
            raise SkipProvider()
        return self.parse(body[0])

    def reverse(self, latitude, longitude):
        body = json_body(
            http(
                "GET",
                f"{self.base()}/reverse",
                params={"lat": latitude, "lon": longitude, "format": "jsonv2", "addressdetails": 1},
                headers=UA_HEADERS,
            )
        )
        if not body or body.get("error"):
            raise SkipProvider()
        return self.parse(body)


class Photon(GeocodingProvider):
    name = "photon"

    def available(self):
        return True

    def parse(self, feature: dict) -> dict:
        properties = feature.get("properties") or {}
        coordinates = (feature.get("geometry") or {}).get("coordinates") or [None, None]
        label = ", ".join(
            str(properties[key]) for key in ("name", "city", "state", "country") if properties.get(key)
        )
        code = properties.get("countrycode")
        return place_result(
            label, coordinates[1], coordinates[0], properties.get("city"), properties.get("country"), code.upper() if code else None
        )

    def geocode(self, query):
        body = json_body(http("GET", "https://photon.komoot.io/api/", params={"q": query, "limit": 1}, headers=UA_HEADERS))
        features = body.get("features") or []
        if not features:
            raise SkipProvider()
        return self.parse(features[0])

    def reverse(self, latitude, longitude):
        body = json_body(
            http("GET", "https://photon.komoot.io/reverse", params={"lat": latitude, "lon": longitude}, headers=UA_HEADERS)
        )
        features = body.get("features") or []
        if not features:
            raise SkipProvider()
        return self.parse(features[0])


class MapsCo(GeocodingProvider):
    name = "maps_co"
    required = ("MAPS_CO_API_KEY",)

    def parse(self, item: dict) -> dict:
        address = item.get("address") or {}
        city = address.get("city") or address.get("town") or address.get("village")
        code = address.get("country_code")
        return place_result(
            item.get("display_name"), item.get("lat"), item.get("lon"), city, address.get("country"), code.upper() if code else None
        )

    def geocode(self, query):
        body = http("GET", "https://geocode.maps.co/search", params={"q": query, "api_key": env("MAPS_CO_API_KEY")}).json()
        if not body:
            raise SkipProvider()
        return self.parse(body[0])

    def reverse(self, latitude, longitude):
        body = json_body(
            http(
                "GET",
                "https://geocode.maps.co/reverse",
                params={"lat": latitude, "lon": longitude, "api_key": env("MAPS_CO_API_KEY")},
            )
        )
        if not body or body.get("error"):
            raise SkipProvider()
        return self.parse(body)


def known(value) -> str | None:
    if not value or str(value).lower() in ("other", "unk", "unknown", "generic"):
        return None
    return str(value)


def device_result(browser, os_name, kind) -> dict:
    browser = known(browser)
    os_name = known(os_name)
    if browser and os_name:
        label = f"{browser} on {os_name}"
    else:
        label = browser or os_name or "Unknown device"
    return {"device_name": label, "browser": browser, "os": os_name, "device_type": known(kind) or "unknown"}


class DeviceProvider(Provider):
    kinds = ("device",)

    def detect(self, user_agent: str) -> dict:
        raise NotImplementedError


class UserAgentsDetector(DeviceProvider):
    name = "user_agents"

    def available(self):
        return parse_user_agent is not None

    def detect(self, user_agent):
        parsed = parse_user_agent(user_agent)
        if parsed.is_bot:
            kind = "bot"
        elif parsed.is_tablet:
            kind = "tablet"
        elif parsed.is_mobile:
            kind = "mobile"
        else:
            kind = "desktop"
        return device_result(parsed.browser.family, parsed.os.family, kind)


class UaParserDetector(DeviceProvider):
    name = "ua_parser"

    def available(self):
        return user_agent_parser is not None

    def detect(self, user_agent):
        parsed = user_agent_parser.Parse(user_agent)
        return device_result(
            (parsed.get("user_agent") or {}).get("family"),
            (parsed.get("os") or {}).get("family"),
            (parsed.get("device") or {}).get("family"),
        )


class DeviceDetectorLib(DeviceProvider):
    name = "device_detector"

    def available(self):
        return DeviceDetector is not None

    def detect(self, user_agent):
        parsed = DeviceDetector(user_agent).parse()
        return device_result(parsed.client_name(), parsed.os_name(), parsed.device_type())


class FiftyOneDegrees(DeviceProvider):
    name = "fiftyone"
    required = ("FIFTYONE_RESOURCE_KEY",)

    def detect(self, user_agent):
        body = json_body(
            http(
                "GET",
                f"https://cloud.51degrees.com/api/v4/{env('FIFTYONE_RESOURCE_KEY')}.json",
                params={"User-Agent": user_agent},
            )
        )
        device = body.get("device") or {}

        def first(value):
            if isinstance(value, list):
                return value[0] if value else None
            return value

        return device_result(first(device.get("browsername")), first(device.get("platformname")), first(device.get("devicetype")))


class BuiltinDetector(DeviceProvider):
    name = "builtin"

    def available(self):
        return True

    def detect(self, user_agent):
        label = device_name(user_agent)
        return {"device_name": label, "browser": None, "os": None, "device_type": "unknown"}


class Router:
    def __init__(self):
        self.registry: dict[str, dict[str, Provider]] = {}

    def register(self, provider: Provider) -> None:
        for kind in provider.kinds:
            self.registry.setdefault(kind, {})[provider.name] = provider

    def all_providers(self) -> list[Provider]:
        unique = {}
        for providers in self.registry.values():
            for provider in providers.values():
                unique[id(provider)] = provider
        return list(unique.values())

    def order_for(self, kind: str, tenant_options: dict | None) -> list[str]:
        override = ((tenant_options or {}).get("provider_order") or {}).get(kind)
        if override:
            return list(override)
        stored = cache.get(f"cfg:order:{kind}")
        if stored:
            try:
                value = json.loads(stored)
                if isinstance(value, list) and value:
                    return [str(item) for item in value]
            except ValueError:
                pass
        raw = env(f"{kind.upper()}_PROVIDER_ORDER")
        if raw:
            return [item.strip() for item in raw.split(",") if item.strip()]
        return list(DEFAULT_ORDERS[kind])

    def circuit_open(self, name: str) -> bool:
        return cache.exists(f"cb:open:{name}")

    def record_failure(self, name: str, exc: Exception) -> None:
        cache.set(f"ph:err:{name}", f"{type(exc).__name__}:{str(exc)[:80]}", ex=86400)
        count = cache.incr(f"cb:fail:{name}", ex=CIRCUIT_WINDOW)
        if count >= CIRCUIT_THRESHOLD:
            cache.set(f"cb:open:{name}", "1", ex=CIRCUIT_SECONDS)
            cache.delete(f"cb:fail:{name}")
            log_event(logger, logging.WARNING, "provider circuit opened", provider=name, seconds=CIRCUIT_SECONDS)

    def record_success(self, name: str) -> None:
        cache.set(f"ph:ok:{name}", str(int(time.time())), ex=86400)
        cache.delete(f"cb:fail:{name}")

    def candidates(self, kind: str, tenant_options: dict | None = None) -> list[Provider]:
        registry = self.registry.get(kind, {})
        names = []
        for token in self.order_for(kind, tenant_options):
            names.extend(ALIASES.get(token, [token]))
        ordered = []
        seen = set()
        for name in names:
            provider = registry.get(name)
            if provider is not None and name not in seen:
                seen.add(name)
                ordered.append(provider)
        usable = [provider for provider in ordered if provider.available()]
        free = [provider for provider in usable if provider.virtual or not self.circuit_open(provider.name)]
        if not any(not provider.virtual for provider in free):
            return usable
        return free

    def run(self, kind, call, tenant_options=None, deadline=None, allow_virtual=False):
        attempts = []
        for provider in self.candidates(kind, tenant_options):
            if deadline is not None and time.monotonic() > deadline:
                attempts.append({"provider": provider.name, "error": "deadline"})
                break
            if provider.virtual:
                if allow_virtual:
                    return provider, None
                continue
            try:
                result = call(provider)
            except SkipProvider:
                continue
            except Exception as exc:
                self.record_failure(provider.name, exc)
                attempts.append({"provider": provider.name, "error": str(exc)[:80]})
                continue
            self.record_success(provider.name)
            return provider, result
        raise AllProvidersFailed(kind, attempts)


router = Router()

for provider_class in (
    Postmark,
    Resend,
    Brevo,
    Mailjet,
    SmtpGmail,
    Mailgun,
    SendGrid,
    GmailApi,
    Firebase,
    Supabase,
    Ntfy,
    Gotify,
    Apprise,
    Zenziva,
    Twilio,
    Vonage,
    Termii,
    Fonnte,
    Wablas,
    MessageBird,
    TelegramBot,
    TextBee,
    MetaWhatsApp,
    Sidecar,
    Neonize,
    UiAlert,
    CloudflareR2,
    AwsS3,
    SupabaseStorage,
    ImageKit,
    ImgBB,
    GithubStorage,
    LocalStorage,
    IpapiCo,
    IpApi,
    IpGeolocation,
    IpWhoIs,
    Nominatim,
    Photon,
    MapsCo,
    UserAgentsDetector,
    UaParserDetector,
    DeviceDetectorLib,
    FiftyOneDegrees,
    BuiltinDetector,
):
    router.register(provider_class())


def send_message(msg: Message) -> Delivery:
    deadline = time.monotonic() + float(env("ROUTER_TOTAL_TIMEOUT_SECONDS", "25"))

    def attempt(provider):
        if not provider.accepts(msg):
            raise SkipProvider()
        provider.send(msg)

    try:
        provider, _ = router.run(msg.kind, attempt, msg.tenant_options, deadline, msg.allow_ui_alert)
    except AllProvidersFailed as exc:
        log_event(
            logger,
            logging.WARNING,
            "delivery failed",
            kind=msg.kind,
            purpose=msg.purpose,
            attempts=exc.attempts,
        )
        raise
    log_event(logger, logging.INFO, "delivery done", kind=msg.kind, purpose=msg.purpose, provider=provider.name)
    return Delivery(provider=provider.name, channel=msg.kind, ui_alert=provider.virtual)


def locate_ip(ip: str) -> dict | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not address.is_global:
        return None
    key = f"geo:{ip}"
    cached = cache.get(key)
    if cached:
        return json.loads(cached)
    try:
        _, result = router.run("geoip", lambda provider: provider.lookup(ip))
    except AllProvidersFailed:
        return None
    cache.set(key, json.dumps(result), ex=86400)
    return result


def location_label(geo: dict | None) -> str | None:
    if not geo:
        return None
    parts = [geo.get("city"), geo.get("country")]
    label = ", ".join(str(part) for part in parts if part)
    return label or None


def geocode_address(query: str) -> dict | None:
    query = query.strip()
    if not query:
        return None
    key = "gc:" + hashlib.sha256(query.lower().encode("utf-8")).hexdigest()[:32]
    cached = cache.get(key)
    if cached:
        return json.loads(cached)
    try:
        _, result = router.run("geocoding", lambda provider: provider.geocode(query))
    except AllProvidersFailed:
        return None
    cache.set(key, json.dumps(result), ex=604800)
    return result


def reverse_geocode(latitude: float, longitude: float) -> dict | None:
    key = f"rgc:{round(latitude, 4)}:{round(longitude, 4)}"
    cached = cache.get(key)
    if cached:
        return json.loads(cached)
    try:
        _, result = router.run("geocoding", lambda provider: provider.reverse(latitude, longitude))
    except AllProvidersFailed:
        return None
    cache.set(key, json.dumps(result), ex=604800)
    return result


def detect_device(user_agent: str) -> dict:
    user_agent = (user_agent or "")[:512]
    key = "ua:" + hashlib.sha256(user_agent.encode("utf-8")).hexdigest()[:32]
    cached = cache.get(key)
    if cached:
        return json.loads(cached)
    try:
        _, result = router.run("device", lambda provider: provider.detect(user_agent))
    except AllProvidersFailed:
        result = {"device_name": device_name(user_agent), "browser": None, "os": None, "device_type": "unknown"}
    cache.set(key, json.dumps(result), ex=86400)
    return result


def store_file(key: str, data: bytes, content_type: str, purpose: str = "file") -> dict:
    provider, result = router.run("storage", lambda item: item.put(key, data, content_type, purpose))
    return {"url": result["url"], "provider": provider.name, "key": key, "ref": result.get("ref") or {}}


def remove_file(stored: dict) -> bool:
    provider = router.registry.get("storage", {}).get(stored.get("provider", ""))
    if provider is None or not provider.available():
        return False
    try:
        return bool(provider.delete(stored["key"], stored.get("ref") or {}))
    except ProviderError:
        return False


def resize_avatar(data: bytes, max_side: int = 512) -> tuple[bytes, str]:
    Image.MAX_IMAGE_PIXELS = 40_000_000
    try:
        image = Image.open(io.BytesIO(data))
        image.load()
        image = ImageOps.exif_transpose(image)
        if image.mode not in ("RGB", "RGBA"):
            image = image.convert("RGBA" if "transparency" in image.info else "RGB")
        image.thumbnail((max_side, max_side), Image.Resampling.LANCZOS)
        buffer = io.BytesIO()
        image.save(buffer, format="WEBP", quality=85, method=4)
    except (OSError, ValueError, Image.DecompressionBombError) as exc:
        raise AppError(400, "invalid_image", "The uploaded file is not a valid image") from exc
    return buffer.getvalue(), "image/webp"


def captcha_enabled() -> bool:
    return bool(env("CAPTCHA_SECRET"))


def verify_captcha(token: str, ip: str) -> bool:
    if not captcha_enabled():
        return True
    if not token:
        return False
    endpoints = {
        "turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        "hcaptcha": "https://hcaptcha.com/siteverify",
        "recaptcha": "https://www.google.com/recaptcha/api/siteverify",
    }
    url = endpoints.get(env("CAPTCHA_PROVIDER", "turnstile").lower())
    if url is None:
        return False
    try:
        body = json_body(http("POST", url, data={"secret": env("CAPTCHA_SECRET"), "response": token, "remoteip": ip}))
    except ProviderError:
        return False
    return body.get("success") is True


def provider_health() -> dict:
    report = []
    for provider in router.all_providers():
        if provider.virtual:
            continue
        report.append(
            {
                "name": provider.name,
                "kinds": list(provider.kinds),
                "configured": provider.available(),
                "circuit_open": router.circuit_open(provider.name),
                "last_ok": cache.get(f"ph:ok:{provider.name}"),
                "last_error": cache.get(f"ph:err:{provider.name}"),
            }
        )
    sessions = []
    sidecar = router.registry["whatsapp"]["sidecar"]
    if sidecar.available():
        try:
            sessions = [
                {"id": str(item["id"]), "status": item.get("status", "unknown")} for item in sidecar.sessions(fresh=True)
            ]
        except ProviderError:
            sessions = []
    return {"providers": report, "wa_sessions": sessions}