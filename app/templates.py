import html
from string import Template

from app.config import settings

TEMPLATES = {
    "welcome": {
        "id": {
            "subject": "Selamat datang di $app_name",
            "text": "Halo $name,\n\nAkun Anda di $app_name sudah aktif. Terima kasih telah bergabung.",
        },
        "en": {
            "subject": "Welcome to $app_name",
            "text": "Hi $name,\n\nYour $app_name account is now active. Thanks for joining.",
        },
    },
    "email_verification": {
        "id": {
            "subject": "Verifikasi email Anda di $app_name",
            "text": (
                "Halo $name,\n\nMasukkan kode berikut untuk memverifikasi email Anda (berlaku $minutes menit):\n\n"
                "$code\n\nAtau buka tautan ini (berlaku $hours jam):\n$link\n\n"
                "Jika Anda tidak mendaftar, abaikan email ini."
            ),
            "short": "$app_name: kode verifikasi Anda $code. Berlaku $minutes menit.",
        },
        "en": {
            "subject": "Verify your email for $app_name",
            "text": (
                "Hi $name,\n\nEnter this code to verify your email (valid for $minutes minutes):\n\n"
                "$code\n\nOr open this link (valid for $hours hours):\n$link\n\n"
                "If you did not sign up, ignore this email."
            ),
            "short": "$app_name: your verification code is $code. Valid for $minutes minutes.",
        },
    },
    "email_otp": {
        "id": {
            "subject": "Kode masuk $app_name: $code",
            "text": (
                "Gunakan kode berikut untuk masuk ke $app_name (berlaku $minutes menit):\n\n$code\n\n"
                "Jangan bagikan kode ini kepada siapa pun."
            ),
        },
        "en": {
            "subject": "Your $app_name sign-in code: $code",
            "text": (
                "Use this code to sign in to $app_name (valid for $minutes minutes):\n\n$code\n\n"
                "Never share this code with anyone."
            ),
        },
    },
    "otp": {
        "id": {
            "subject": "Kode verifikasi $app_name",
            "text": "$app_name: kode verifikasi Anda $code. Berlaku $minutes menit. Jangan bagikan kode ini kepada siapa pun.",
        },
        "en": {
            "subject": "$app_name verification code",
            "text": "$app_name: your verification code is $code. Valid for $minutes minutes. Never share this code.",
        },
    },
    "magic_link": {
        "id": {
            "subject": "Tautan masuk $app_name",
            "text": (
                "Klik tautan berikut untuk masuk ke $app_name (berlaku $magic_minutes menit, sekali pakai):\n"
                "$link\n\nJika Anda tidak memintanya, abaikan email ini."
            ),
        },
        "en": {
            "subject": "Your $app_name sign-in link",
            "text": (
                "Open this link to sign in to $app_name (valid for $magic_minutes minutes, single use):\n"
                "$link\n\nIf you did not request it, ignore this email."
            ),
        },
    },
    "password_reset": {
        "id": {
            "subject": "Reset password $app_name",
            "text": (
                "Halo $name,\n\nKami menerima permintaan reset password. Buka tautan berikut "
                "(berlaku $reset_minutes menit, sekali pakai):\n$link\n\n"
                "Jika Anda tidak memintanya, abaikan email ini."
            ),
        },
        "en": {
            "subject": "Reset your $app_name password",
            "text": (
                "Hi $name,\n\nWe received a request to reset your password. Open this link "
                "(valid for $reset_minutes minutes, single use):\n$link\n\n"
                "If you did not request it, ignore this email."
            ),
        },
    },
    "password_changed": {
        "id": {
            "subject": "Password $app_name Anda telah diubah",
            "text": (
                "Halo $name,\n\nPassword akun Anda baru saja diubah. Jika ini bukan Anda, "
                "segera reset password dan hubungi dukungan."
            ),
        },
        "en": {
            "subject": "Your $app_name password was changed",
            "text": (
                "Hi $name,\n\nYour account password was just changed. If this was not you, "
                "reset your password right away and contact support."
            ),
        },
    },
    "suspicious_activity": {
        "id": {
            "subject": "Aktivitas mencurigakan di akun $app_name",
            "text": (
                "Halo $name,\n\nKami mendeteksi aktivitas tidak biasa: $reason.\nIP: $ip\nPerangkat: $device\n"
                "Lokasi: $location\nWaktu: $time\n\nJika ini bukan Anda, segera ganti password."
            ),
        },
        "en": {
            "subject": "Suspicious activity on your $app_name account",
            "text": (
                "Hi $name,\n\nWe detected unusual activity: $reason.\nIP: $ip\nDevice: $device\n"
                "Location: $location\nTime: $time\n\nIf this was not you, change your password now."
            ),
        },
    },
    "new_device_login": {
        "id": {
            "subject": "Login dari perangkat baru di $app_name",
            "text": (
                "Halo $name,\n\nAkun Anda baru saja dipakai login dari perangkat baru.\nPerangkat: $device\n"
                "IP: $ip\nLokasi: $location\nWaktu: $time\n\nJika ini bukan Anda, cabut sesi dan ganti password."
            ),
        },
        "en": {
            "subject": "New device sign-in on $app_name",
            "text": (
                "Hi $name,\n\nYour account was just signed in from a new device.\nDevice: $device\n"
                "IP: $ip\nLocation: $location\nTime: $time\n\nIf this was not you, revoke sessions and change your password."
            ),
        },
    },
    "contact_changed": {
        "id": {
            "subject": "Perubahan kontak akun $app_name",
            "text": (
                "Halo $name,\n\nSebuah $contact_type pada akun Anda telah $action. Jika ini bukan Anda, "
                "segera amankan akun Anda."
            ),
        },
        "en": {
            "subject": "Contact change on your $app_name account",
            "text": (
                "Hi $name,\n\nA $contact_type on your account was $action. If this was not you, "
                "secure your account right away."
            ),
        },
    },
    "account_locked": {
        "id": {
            "subject": "Akun $app_name Anda dikunci sementara",
            "text": (
                "Halo $name,\n\nAkun Anda dikunci sementara karena terlalu banyak percobaan gagal. "
                "Kunci akan terbuka otomatis dalam $lock_minutes menit."
            ),
        },
        "en": {
            "subject": "Your $app_name account is temporarily locked",
            "text": (
                "Hi $name,\n\nYour account is temporarily locked after too many failed attempts. "
                "It will unlock automatically in $lock_minutes minutes."
            ),
        },
    },
    "account_unlocked": {
        "id": {
            "subject": "Akun $app_name Anda sudah dibuka",
            "text": "Halo $name,\n\nKunci pada akun Anda telah dibuka. Anda bisa login kembali.",
        },
        "en": {
            "subject": "Your $app_name account is unlocked",
            "text": "Hi $name,\n\nYour account has been unlocked. You can sign in again.",
        },
    },
    "newsletter": {
        "id": {"subject": "$subject", "text": "$content"},
        "en": {"subject": "$subject", "text": "$content"},
    },
}

FOOTERS = {
    "id": "Email ini dikirim otomatis oleh $app_name.",
    "en": "This email was sent automatically by $app_name.",
}

SHELL = (
    '<!doctype html><html><body style="margin:0;padding:24px;background:#f4f5f7;'
    "font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2430\">"
    '<div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:14px;padding:28px">'
    '<div style="font-size:15px;font-weight:600;color:#5b5bd6;margin-bottom:16px">$app</div>'
    '<div style="font-size:15px;line-height:1.6">$body</div>'
    '<div style="margin-top:24px;font-size:12px;color:#8a90a0">$footer</div>'
    "</div></body></html>"
)


def app_name(tenant) -> str:
    options = tenant.options or {}
    return options.get("app_name") or tenant.name


def lookup_template(tenant, name: str, locale: str) -> dict:
    variants = TEMPLATES[name]
    base = variants.get(locale) or variants["id"]
    custom = (tenant.options or {}).get("templates", {}).get(name)
    if not isinstance(custom, dict):
        return base
    if any(key in custom for key in ("subject", "text", "short", "html")):
        return {**base, **custom}
    localized = custom.get(locale) or custom.get("id") or custom.get("en")
    if isinstance(localized, dict):
        return {**base, **localized}
    return base


def build_html(app: str, text: str, code: str, footer: str) -> str:
    lines = []
    for line in text.split("\n"):
        stripped = line.strip()
        escaped = html.escape(line)
        if code and stripped == code:
            lines.append(
                '<div style="font-size:30px;font-weight:700;letter-spacing:6px;margin:14px 0;color:#1f2430">'
                f"{escaped}</div>"
            )
        elif stripped.startswith("http"):
            href = html.escape(stripped, quote=True)
            lines.append(f'<a href="{href}" style="color:#5b5bd6;word-break:break-all">{escaped}</a>')
        else:
            lines.append(escaped)
    return Template(SHELL).safe_substitute(
        app=html.escape(app), body="<br>".join(lines), footer=html.escape(footer)
    )


def render(tenant, name, /, locale: str = "id", short: bool = False, **variables) -> dict:
    if locale not in ("id", "en"):
        locale = "id"
    template = lookup_template(tenant, name, locale)
    context = {
        "app_name": app_name(tenant),
        "minutes": str(max(settings.otp_ttl_seconds // 60, 1)),
        "hours": str(max(settings.email_verify_ttl_seconds // 3600, 1)),
        "magic_minutes": str(max(settings.magic_link_ttl_seconds // 60, 1)),
        "reset_minutes": str(max(settings.password_reset_ttl_seconds // 60, 1)),
        "lock_minutes": str(settings.lockout_minutes),
        "code": "",
        "link": "",
    }
    context.update({key: "" if value is None else str(value) for key, value in variables.items()})
    if not context.get("name"):
        context["name"] = "Pengguna" if locale == "id" else "there"
    subject = Template(template.get("subject", "")).safe_substitute(context)
    if short and template.get("short"):
        source = template["short"]
    elif short and name == "otp":
        source = template["text"]
    else:
        source = template.get("text", "")
    text = Template(source).safe_substitute(context)
    if short:
        return {"subject": subject, "text": text, "html": ""}
    footer = Template(FOOTERS[locale]).safe_substitute(context)
    custom_html = template.get("html")
    if custom_html:
        escaped = {key: html.escape(value) for key, value in context.items()}
        body = Template(custom_html).safe_substitute(escaped)
    else:
        body = build_html(context["app_name"], text, context["code"], footer)
    return {"subject": subject, "text": text, "html": body}