"""
Secret detection rules.

Every rule has a severity reflecting the *typical* impact if the value
is real and live. Matches are indicators: the report always tells the
user to verify and rotate, never claims a key is definitely valid.
"""

import base64
import json
import re
from dataclasses import dataclass, field

CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

SEVERITY_ORDER = [CRITICAL, HIGH, MEDIUM, LOW, INFO]


@dataclass
class SecretRule:
    id: str
    title: str
    severity: str
    pattern: str
    description: str
    recommendation: str
    # Only apply to human-readable text files (configs, JS bundles...),
    # not to DEX / native string tables. Used for noisy generic rules.
    text_only: bool = False
    group: int = 0
    validator: object = None
    flags: int = 0
    regex: object = field(init=False, repr=False)

    def __post_init__(self):
        self.regex = re.compile(self.pattern, self.flags)


ROTATE = (
    "Revoke/rotate this credential immediately, remove it from the app, "
    "and move the privileged call to your backend. Anything shipped in an "
    "APK can be extracted by anyone who downloads the app."
)

_PLACEHOLDER_WORDS = (
    "example", "your_", "your-", "yourkey", "xxxx", "placeholder", "changeme",
    "dummy", "sample", "insert", "<", "${", "{{", "replace", "redacted",
    "fake", "todo", "abcdef", "123456", "000000",
)


def is_placeholder(value):
    v = value.lower()
    if any(w in v for w in _PLACEHOLDER_WORDS):
        return True
    core = re.sub(r"[^a-z0-9]", "", v)
    if len(core) >= 8 and len(set(core)) <= 3:
        return True
    return False


def _shannon_ok(value, minimum=3.0):
    import math
    if not value:
        return False
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    entropy = -sum(c / n * math.log2(c / n) for c in counts.values())
    return entropy >= minimum


def _b64url_json(part):
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part.encode()))


def jwt_validator(value):
    """
    Decode a JWT and adjust severity by its claims.
    Returns None to drop, or (severity, extra_note).
    """
    try:
        header = _b64url_json(value.split(".")[0])
        payload = _b64url_json(value.split(".")[1])
    except Exception:
        return None
    if not isinstance(header, dict) or "alg" not in header:
        return None
    if not isinstance(payload, dict):
        return None
    role = str(payload.get("role", "")).lower()
    iss = str(payload.get("iss", ""))
    if role == "service_role":
        return (
            CRITICAL,
            "This is a Supabase service_role key: it bypasses Row Level "
            "Security and gives full database access.",
        )
    if role == "anon":
        return (
            INFO,
            "This looks like a Supabase anon (public) key. It is designed to "
            "be shipped in apps, but only safe if Row Level Security is "
            "enabled on every table.",
        )
    note = "Claims: " + ", ".join(sorted(payload.keys())[:8])
    if "exp" not in payload:
        note += ". The token has no expiry (exp)."
        return (HIGH, note + f" Issuer: {iss}" if iss else note)
    return (MEDIUM, note)


def generic_validator(value):
    if is_placeholder(value):
        return None
    if not _shannon_ok(value, 3.0):
        return None
    return True


def db_url_validator(value):
    # Only flag connection strings that embed a password.
    m = re.match(r"^[a-z+]+://([^:/@\s]+):([^@\s]+)@", value, re.I)
    if not m or is_placeholder(m.group(2)) or len(m.group(2)) < 3:
        return None
    return True


SECRET_RULES = [
    SecretRule(
        "private_key", "Private key embedded in app", CRITICAL,
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        "A PEM private key is shipped inside the APK.",
        "Remove the key from the app and regenerate it. Private keys must "
        "never be distributed to clients.",
    ),
    SecretRule(
        "gcp_service_account", "Google Cloud service-account credentials", CRITICAL,
        r'"type"\s*:\s*"service_account"',
        "A Google Cloud service-account JSON file is embedded. It grants "
        "server-level access to your Google Cloud / Firebase project.",
        ROTATE,
    ),
    SecretRule(
        "aws_access_key", "AWS access key ID", CRITICAL,
        r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
        "An AWS access key ID was found. If its secret key is also present, "
        "anyone can act on your AWS account.",
        ROTATE, group=1,
    ),
    SecretRule(
        "aws_secret_key", "AWS secret access key", CRITICAL,
        r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"=:\s]([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
        "An AWS secret access key appears to be hardcoded.",
        ROTATE, group=1, text_only=True,
    ),
    SecretRule(
        "github_token", "GitHub token", CRITICAL,
        r"\b((?:gh[pousr]_[A-Za-z0-9]{36,})|github_pat_[A-Za-z0-9_]{60,})\b",
        "A GitHub access token gives access to your repositories.",
        ROTATE, group=1,
    ),
    SecretRule(
        "openai_key", "OpenAI API key", CRITICAL,
        r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{40,})\b",
        "An OpenAI API key lets anyone spend on your account.",
        ROTATE + " Call the AI provider from your own server.", group=1,
    ),
    SecretRule(
        "anthropic_key", "Anthropic API key", CRITICAL,
        r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})",
        "An Anthropic API key lets anyone spend on your account.",
        ROTATE + " Call the AI provider from your own server.", group=1,
    ),
    SecretRule(
        "google_ai_key_context", "Gemini / Google AI key", HIGH,
        r"(?i)(?:gemini|generativelanguage|genai).{0,60}?\b(AIza[0-9A-Za-z_-]{35})\b",
        "A Google API key used near Gemini/Generative Language code. These "
        "keys are billable and frequently abused when leaked.",
        ROTATE, group=1, text_only=True,
    ),
    SecretRule(
        "stripe_secret", "Stripe secret key (live)", CRITICAL,
        r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b",
        "A live Stripe secret key allows charges, refunds and reading "
        "customer data.",
        ROTATE, group=1,
    ),
    SecretRule(
        "stripe_test", "Stripe secret key (test)", MEDIUM,
        r"\b((?:sk|rk)_test_[0-9a-zA-Z]{20,})\b",
        "A Stripe test-mode secret key. Not directly billable, but it "
        "reveals your Stripe account and test data.",
        "Remove it from the app; secret keys belong only on your server.",
        group=1,
    ),
    SecretRule(
        "sendgrid", "SendGrid API key", CRITICAL,
        r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
        "A SendGrid key lets anyone send email as your domain.",
        ROTATE, group=1,
    ),
    SecretRule(
        "slack_token", "Slack token", HIGH,
        r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
        "A Slack token grants access to your Slack workspace.",
        ROTATE, group=1,
    ),
    SecretRule(
        "slack_webhook", "Slack webhook URL", HIGH,
        r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)",
        "Anyone can post messages to your Slack channel with this webhook.",
        ROTATE, group=1,
    ),
    SecretRule(
        "discord_webhook", "Discord webhook URL", HIGH,
        r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,})",
        "Anyone can post to your Discord channel with this webhook.",
        ROTATE, group=1,
    ),
    SecretRule(
        "telegram_bot", "Telegram bot token", HIGH,
        r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b",
        "A Telegram bot token gives full control of the bot.",
        ROTATE, group=1,
    ),
    SecretRule(
        "twilio_key", "Twilio API key", HIGH,
        r"\b(SK[0-9a-fA-F]{32})\b",
        "A Twilio API key SID; combined with its secret it allows sending "
        "SMS/calls billed to you.",
        ROTATE, group=1,
    ),
    SecretRule(
        "mailgun", "Mailgun API key", HIGH,
        r"\b(key-[0-9a-zA-Z]{32})\b",
        "A Mailgun key lets anyone send email from your domain.",
        ROTATE, group=1,
    ),
    SecretRule(
        "google_oauth_secret", "Google OAuth client secret", HIGH,
        r"\b(GOCSPX-[A-Za-z0-9_-]{28})\b",
        "An OAuth client secret should never be in a mobile app; mobile "
        "clients are public clients and must use PKCE instead.",
        ROTATE, group=1,
    ),
    SecretRule(
        "facebook_token", "Facebook access token", HIGH,
        r"\b(EAA[A-Za-z0-9]{80,})\b",
        "A Facebook/Meta access token grants API access as your app or user.",
        ROTATE, group=1,
    ),
    SecretRule(
        "braintree", "Braintree / PayPal production token", CRITICAL,
        r"(access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32})",
        "A Braintree production access token allows payment operations.",
        ROTATE, group=1,
    ),
    SecretRule(
        "mapbox_secret", "Mapbox secret token", HIGH,
        r"\b(sk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})",
        "A Mapbox secret (sk.) token. Only public (pk.) tokens belong in apps.",
        ROTATE, group=1,
    ),
    SecretRule(
        "azure_storage", "Azure storage connection string", CRITICAL,
        r"(DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,})",
        "An Azure storage account key gives full access to the storage account.",
        ROTATE, group=1,
    ),
    SecretRule(
        "db_url", "Database connection string with password", CRITICAL,
        r"\b((?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://[^\s'\"<>]+)",
        "A database URL with embedded username and password. Mobile apps "
        "should never connect directly to a database.",
        ROTATE, group=1, validator=db_url_validator,
    ),
    SecretRule(
        "url_credentials", "URL with embedded credentials", HIGH,
        r"(https?://[A-Za-z0-9._%-]{1,64}:[^@\s/'\"<>]{3,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
        "A URL contains a username and password.",
        ROTATE, group=1,
        validator=lambda v: None if is_placeholder(v) else True,
    ),
    SecretRule(
        "jwt", "Hardcoded JWT token", MEDIUM,
        r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})",
        "A JSON Web Token is hardcoded in the app.",
        "Do not ship long-lived tokens. Issue short-lived tokens to each "
        "user after login.",
        group=1, validator=jwt_validator,
    ),
    SecretRule(
        "google_api_key", "Google API key", LOW,
        r"\b(AIza[0-9A-Za-z_-]{35})\b",
        "A Google API key. Firebase/Maps keys are expected in Android apps, "
        "but an unrestricted key can be abused on your bill (Maps, Gemini, "
        "Places, etc.).",
        "In Google Cloud Console, restrict the key to your Android package "
        "name + SHA-1 signing certificate and to only the APIs it needs.",
        group=1,
    ),
    SecretRule(
        "generic_password", "Hardcoded password", MEDIUM,
        r"""(?i)\b(?:password|passwd|pwd|db_pass(?:word)?)["']?\s*[:=]\s*["']([^"'\s]{6,64})["']""",
        "A password appears to be assigned in a bundled file.",
        "Remove hardcoded passwords. Authenticate users against your backend.",
        text_only=True, group=1, validator=generic_validator,
    ),
    SecretRule(
        "generic_secret", "Hardcoded secret / API key", MEDIUM,
        r"""(?i)\b(?:secret|client_secret|api_?secret|private_?key|api_?key|access_?token|auth_?token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{16,128})["']""",
        "A value assigned to a secret-looking variable in a bundled file.",
        "If this value grants access to a paid or private service, move it "
        "to your backend and rotate it.",
        text_only=True, group=1, validator=generic_validator,
    ),
    SecretRule(
        "env_line", "Environment variable secret", HIGH,
        r"""(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|PRIVATE|API_KEY|APIKEY)[A-Z0-9_]*\s*=\s*["']?([^\s"'#]{8,})""",
        "A secret-looking environment variable is bundled (typical of a "
        "shipped .env file, e.g. flutter_dotenv or react-native-config).",
        "Do not bundle .env files with secrets. Anything in assets is "
        "readable by anyone.",
        text_only=True, group=1, validator=generic_validator,
    ),
]


# Informational URL indicators (not secrets, but useful to review).
FIREBASE_DB_RE = re.compile(r"https://[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)")
SUPABASE_RE = re.compile(r"https://[a-z0-9]{20}\.supabase\.co")
HTTP_URL_RE = re.compile(r"\bhttp://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:/[^\s'\"<>]*)?")
PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{2,5})?\b"
)

HTTP_ALLOWLIST = (
    "schemas.android.com", "www.w3.org", "xmlpull.org", "ns.adobe.com",
    "apache.org", "xml.org", "json-schema.org", "purl.org", "localhost",
    "schemas.xmlsoap.org", "www.google.com/schemas", "javax.xml",
    "schemas.microsoft.com", "www.slf4j.org", "xml.apache.org", "openxmlformats.org",
    "example.com", "example.org", "jabber.org", "ietf.org", "unicode.org",
    "dashif.org", "ns.google.com", "iptc.org", "exslt.org", "relaxng.org",
)


def mask_secret(value):
    """Never reveal a full secret: keep a short prefix/suffix only."""
    value = value.strip()
    if len(value) <= 10:
        return value[:2] + "*" * max(1, len(value) - 2)
    keep = 6 if len(value) > 24 else 4
    return value[:keep] + "*" * min(16, len(value) - keep - 4) + value[-4:]


# Sensitive files that should never be inside a published APK.
SENSITIVE_FILES = [
    # (regex on lowercase path, severity, title, description)
    (r"(^|/)\.env(\.[a-z0-9_-]+)?$", HIGH, "Environment file bundled",
     "A .env file is shipped inside the app. These often contain API keys and backend secrets."),
    (r"\.(jks|keystore)$", HIGH, "Java keystore bundled",
     "A keystore file is shipped. If it is your signing or client keystore, it may expose private keys."),
    (r"\.(p12|pfx)$", HIGH, "PKCS#12 certificate bundle",
     "A .p12/.pfx file usually contains a private key together with a certificate."),
    (r"\.(pem|key)$", MEDIUM, "Key / certificate file bundled",
     "A PEM or key file is shipped. Check whether it contains a private key (reported separately if detected)."),
    (r"(^|/)\.git/", HIGH, "Git metadata bundled",
     "Files from a .git directory are shipped, which can leak source history and remote URLs."),
    (r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$", CRITICAL, "SSH private key bundled",
     "An SSH private key file is shipped inside the app."),
    (r"\.(sqlite|sqlite3|db|realm)$", LOW, "Database file bundled",
     "A database file is shipped. Make sure it contains no user data, credentials or internal records."),
    (r"\.(bak|old|orig|swp|tmp)$", LOW, "Backup / temporary file bundled",
     "Backup or editor temp files can contain stale configuration or code."),
    (r"\.js\.map$|\.bundle\.map$", LOW, "JavaScript source map bundled",
     "Source maps make it trivial to recover your original JavaScript source."),
    (r"(^|/)(credentials|secrets?)\.(json|ya?ml|xml|properties|txt)$", HIGH, "Credentials file bundled",
     "A file named like a credentials store is shipped inside the app."),
    (r"(^|/)(local\.properties|gradle\.properties|keystore\.properties|key\.properties)$", MEDIUM, "Build configuration file bundled",
     "Build property files sometimes hold signing passwords or API keys."),
    (r"\.ds_store$", INFO, "macOS .DS_Store file bundled",
     "Harmless, but it can reveal internal folder names."),
]
SENSITIVE_FILES = [(re.compile(p), s, t, d) for p, s, t, d in SENSITIVE_FILES]


DANGEROUS_PERMISSIONS = {
    "READ_SMS": "read SMS messages", "RECEIVE_SMS": "receive SMS", "SEND_SMS": "send SMS",
    "READ_CALL_LOG": "read call history", "WRITE_CALL_LOG": "modify call history",
    "PROCESS_OUTGOING_CALLS": "see outgoing calls", "CALL_PHONE": "place phone calls",
    "READ_CONTACTS": "read contacts", "WRITE_CONTACTS": "modify contacts",
    "GET_ACCOUNTS": "list accounts on device",
    "ACCESS_FINE_LOCATION": "precise location", "ACCESS_BACKGROUND_LOCATION": "location in background",
    "ACCESS_COARSE_LOCATION": "approximate location",
    "CAMERA": "camera", "RECORD_AUDIO": "microphone",
    "READ_EXTERNAL_STORAGE": "read shared storage", "WRITE_EXTERNAL_STORAGE": "write shared storage",
    "MANAGE_EXTERNAL_STORAGE": "all files access",
    "READ_MEDIA_IMAGES": "photos", "READ_MEDIA_VIDEO": "videos", "READ_MEDIA_AUDIO": "audio files",
    "READ_PHONE_STATE": "phone state / identifiers", "READ_PHONE_NUMBERS": "phone number",
    "BODY_SENSORS": "body sensors", "ACTIVITY_RECOGNITION": "physical activity",
    "READ_CALENDAR": "read calendar", "WRITE_CALENDAR": "modify calendar",
    "SYSTEM_ALERT_WINDOW": "draw over other apps",
    "REQUEST_INSTALL_PACKAGES": "install other apps",
    "QUERY_ALL_PACKAGES": "see all installed apps",
    "BIND_ACCESSIBILITY_SERVICE": "accessibility service (can read the screen)",
    "BIND_DEVICE_ADMIN": "device administrator",
    "PACKAGE_USAGE_STATS": "app usage history",
    "USE_FULL_SCREEN_INTENT": "full-screen notifications",
}

HIGH_RISK_PERMISSIONS = {
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS", "MANAGE_EXTERNAL_STORAGE", "REQUEST_INSTALL_PACKAGES",
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "ACCESS_BACKGROUND_LOCATION",
    "SYSTEM_ALERT_WINDOW", "QUERY_ALL_PACKAGES",
}


# Risky API usage hints found in DEX string tables. These are only hints:
# they can come from third-party libraries.
CODE_HINTS = [
    ("ALLOW_ALL_HOSTNAME_VERIFIER", MEDIUM, "Hostname verification may be disabled",
     "The code references ALLOW_ALL_HOSTNAME_VERIFIER / AllowAllHostnameVerifier, "
     "which accepts TLS certificates for any host and enables man-in-the-middle attacks."),
    ("AllowAllHostnameVerifier", MEDIUM, "Hostname verification may be disabled",
     "The code references AllowAllHostnameVerifier, which accepts TLS certificates for any host."),
    ("setAllowUniversalAccessFromFileURLs", MEDIUM, "WebView universal file access",
     "WebView setAllowUniversalAccessFromFileURLs is used; if enabled, local HTML can read any file or origin."),
    ("addJavascriptInterface", LOW, "WebView JavaScript bridge",
     "addJavascriptInterface exposes native methods to web content. Only load trusted HTTPS content in such WebViews."),
    ("MODE_WORLD_READABLE", MEDIUM, "World-readable file mode",
     "MODE_WORLD_READABLE lets other apps read the app's files."),
    ("AES/ECB/", MEDIUM, "Weak encryption mode (AES/ECB)",
     "AES in ECB mode leaks data patterns. Use AES/GCM."),
    ("DES/CBC/", MEDIUM, "Weak cipher (DES)",
     "DES is broken. Use AES/GCM."),
    ("onReceivedSslError", LOW, "Custom WebView SSL error handling",
     "The app overrides onReceivedSslError. If it calls handler.proceed(), TLS errors are ignored."),
]
