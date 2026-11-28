"""Sır desenleri ve yüksek güven kuralları.

Her kural:
    id       : kısa kimlik
    name     : insan okunur ad
    pattern  : regex (değer grubu 'value' adıyla)
    severity : high | medium | low
    why      : neden tehlikeli
    verify   : isteğe bağlı ek doğrulama (ör. format/uzunluk)

Yanlış pozitif kontrolü: örnek/placeholder değerler ayrı bir listede elenir.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: "re.Pattern[str]"
    severity: str
    why: str
    min_len: int = 8


#: Örnek / placeholder değerler — bunlar sızıntı sayılmaz.
PLACEHOLDER_PATTERNS = [
    re.compile(r"^(?:x{4,}|\.{3,}|\*{3,}|-{3,})$", re.I),
    re.compile(r"^(?:changeme|change_me|replace_me|your[_-]?\w*|example|sample|"
               r"dummy|test|fake|placeholder|todo|none|null|empty)$", re.I),
    re.compile(r"^(?:\$\{|\{\{|<|%\(|@)", re.I),
    re.compile(r"^(?:0{8,}|1{8,}|abc123|password|secret|token|key)$", re.I),
]

RULES = [
    # --- bulut / API sağlayıcıları ---
    Rule("aws_access_key", "AWS Access Key ID",
         re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b"),
         "high", "AWS erişim anahtarı; hesabınıza tam erişim verebilir", 20),
    Rule("aws_secret", "AWS Secret Access Key",
         re.compile(r"(?i)\baws_?secret[_a-z]*\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"),
         "high", "AWS gizli anahtarı; erişim anahtarıyla birlikte kullanılır", 40),
    Rule("github_token", "GitHub Token",
         re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"),
         "high", "GitHub token'ı; repo yazma/silme yetkisi olabilir", 40),
    Rule("github_pat", "GitHub Fine-grained PAT",
         re.compile(r"\b(github_pat_[A-Za-z0-9_]{82,})\b"),
         "high", "GitHub fine-grained token; seçili repolara erişir", 90),
    Rule("gitlab_token", "GitLab Token",
         re.compile(r"\b(glpat-[A-Za-z0-9\-_]{20,})\b"),
         "high", "GitLab kişisel erişim tokeni", 25),
    Rule("slack_token", "Slack Token",
         re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
         "high", "Slack token'ı; mesaj okuma/yazma yetkisi", 15),
    Rule("slack_webhook", "Slack Webhook URL",
         re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,})"),
         "medium", "Slack webhook'u; kanala mesaj gönderilebilir", 25),
    Rule("stripe_key", "Stripe Secret Key",
         re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{20,})\b"),
         "high", "Stripe gizli anahtarı; ödeme işlemi yapılabilir", 25),
    Rule("stripe_restricted", "Stripe Restricted Key",
         re.compile(r"\b(rk_(?:live|test)_[A-Za-z0-9]{20,})\b"),
         "medium", "Stripe kısıtlı anahtarı", 25),
    Rule("openai_key", "OpenAI API Key",
         re.compile(r"\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b"),
         "high", "OpenAI anahtarı; ücretli kullanım", 40),
    Rule("anthropic_key", "Anthropic API Key",
         re.compile(r"\b(sk-ant-[A-Za-z0-9\-_]{20,})\b"),
         "high", "Anthropic anahtarı; ücretli kullanım", 25),
    Rule("google_api", "Google API Key",
         re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
         "medium", "Google API anahtarı", 39),
    Rule("sendgrid_key", "SendGrid API Key",
         re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"),
         "high", "SendGrid anahtarı; e-posta gönderimi", 60),
    Rule("twilio_key", "Twilio Account SID",
         re.compile(r"\b(AC[a-f0-9]{32})\b"),
         "medium", "Twilio hesap SID'i", 34),
    Rule("npm_token", "npm Token",
         re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
         "high", "npm token'ı; paket yayınlama", 36),
    Rule("pypi_token", "PyPI Token",
         re.compile(r"\b(pypi-[A-Za-z0-9_\-]{50,})\b"),
         "high", "PyPI token'ı; paket yayınlama", 50),

    # --- anahtar / sertifika ---
    Rule("private_key", "Private Key",
         re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"),
         "high", "Özel anahtar; kimlik taklidi yapılabilir", 20),
    Rule("jwt", "JSON Web Token",
         re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"),
         "medium", "JWT; süresi dolmamışsa oturum ele geçirilebilir", 40),

    # --- veritabanı / bağlantı dizeleri ---
    Rule("db_url", "Veritabanı Parolalı URL",
         re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://"
                    r"[^\s:@/]+:[^\s@/]{3,}@[^\s]+)"),
         "high", "Bağlantı dizesinde açık parola var", 20),
    Rule("basic_auth_url", "Temel Kimlik Doğrulamalı URL",
         re.compile(r"\b((?:https?)://[^\s:@/]+:[^\s@/]{4,}@[^\s/]+)"),
         "medium", "URL içinde parola", 20),

    # --- anahtar-değer: yüksek entropi ---
    Rule("generic_secret", "Genel Sır Ataması",
         re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|"
                    r"auth[_-]?token|client[_-]?secret|private[_-]?token|"
                    r"password|passwd|pwd)\b\s*[:=]\s*['\"]?([^\s'\"#]{12,})['\"]?"),
         "medium", "Parola/anahtar benzeri bir değer atanmış", 12),
]

#: Parola/anahtar olmayan, gürültü çıkaran anahtar adları
NOISE_KEYS = re.compile(
    r"(?i)(?:password[_-]?(?:field|label|placeholder|hint|min|max|length|policy|"
    r"reset|forgot|changed|_url)|token[_-]?(?:url|endpoint|type|ttl|expir|uri)|"
    r"secret[_-]?(?:name|label|path|dir))")


def is_placeholder(value: str) -> bool:
    """Değer örnek/placeholder mı?"""
    v = value.strip().strip("'\"")
    if len(v) < 4:
        return True
    for pat in PLACEHOLDER_PATTERNS:
        if pat.match(v):
            return True
    return False


def mask(value: str, keep: int = 4) -> str:
    """Değeri maskeler; doğrulama için baş/son birkaç karakter bırakır."""
    v = value.strip().strip("'\"")
    if len(v) <= keep * 2:
        return "*" * len(v)
    return f"{v[:keep]}{'*' * max(4, len(v) - keep * 2)}{v[-keep:]}"


def shannon_entropy(text: str) -> float:
    """Metnin Shannon entropisi (bit/karakter). Yüksek = rastgele görünümlü."""
    import math
    if not text:
        return 0.0
    freq: dict = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())
