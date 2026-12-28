"""Hides passwords, keys and tokens in data that leaves Volk. The stored evidence never changes.

This finds common forms, not every secret: nothing inside base64, nothing in a form that is not listed here.
An attacker can write "password=" in front of anything, so only one value is hidden, never the rest of the line, and a value
that looks like an attack stays visible and is counted.
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from functools import wraps
from typing import Any

from .words import key_words

LIMIT = 200
_NAMES = {"password": "[password hidden]", "key": "[key hidden]", "token": "[token hidden]", "private key": "[private key hidden]", "password hash": "[password hash hidden]", "team secret": "[team secret hidden]"}
PLACEHOLDER = re.compile(r"\[(?:password|key|token|private key|password hash|team secret) hidden(?:, text continues)?\]")

# Formats that nothing else has. Always hidden completely.
_FORMATS = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[A-Za-z0-9+/=\s]|\\+[rn])*(?:-----END [A-Z ]*PRIVATE KEY-----)?")),
    ("token", re.compile(r"(?<![\w-])eyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]+)?")),
    ("token", re.compile(r"(?<=\bBearer )\s{0,20}(?=[\w.~+/=-]{0,200}\d)[\w.~+/=-]{16,}", re.IGNORECASE)),
    ("password", re.compile(r"(?<=Authorization: Basic )[A-Za-z0-9+/=]{8,}", re.IGNORECASE)),
    ("key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_\w{22,}")),
    ("token", re.compile(r"\bxox[abeoprs]-[\w-]{10,}")),
    ("token", re.compile(r"(?<=hooks\.slack\.com/services/)[\w/]{20,}")),
    ("key", re.compile(r"\bAIza[\w-]{35}\b")),
    ("key", re.compile(r"\bsk-(?=[\w-]{0,100}\d)(?=[\w-]{0,100}[A-Z])[\w-]{20,}")),
    ("key", re.compile(r"(?<=AccountKey=)[A-Za-z0-9+/]{40,}={0,2}|(?<=SharedAccessKey=)[A-Za-z0-9+/]{30,}={0,2}", re.IGNORECASE)),
    ("token", re.compile(r"(?<=[?&]sig=)[\w%+/=-]{20,}", re.IGNORECASE)),
]

_VALUE = r"""(?:"(?P<dq>[^"\r\n]+?)\\?"|'(?P<sq>[^'\r\n]+?)\\?'|(?P<bare>[^\s"'`;,&|<>]+))"""
# "bypass=" and "monkey:" are no secrets, so the short words must begin a word: DB_PWD, dbPwd, pwd.
# Every length below is limited, because attackers write log text.
_START = r"(?:(?<![A-Za-z])|(?-i:(?<=[a-z])(?=[A-Z])))"
_PASSWORD = rf"(?:password|passwort|kennwort|passwd|passphrase|{_START}pwd)"
# The word in other large languages, with and without accents. Some of them also mean "key", "word" or "code",
# so they count only with = or : behind them, never as an option, and only as a whole word.
_WORDS = ("contraseña", "contrasena", "clave", "mot de passe", "mot_de_passe", "motdepasse", "mdp", "senha", "palavra-passe", "parola", "parola d'ordine", "wachtwoord", "hasło", "haslo", "lösenord", "losenord",
          "adgangskode", "passord", "salasana", "heslo", "jelszó", "jelszo", "parolă", "şifre", "sifre", "lozinka", "пароль", "κωδικός", "סיסמה", "كلمة المرور", "كلمة السر", "गुप्तशब्द", "kata sandi", "mật khẩu", "mat khau", "รหัสผ่าน",
          "密码", "密碼", "口令", "パスワード", "비밀번호", "암호")
_OTHER = "|".join(re.escape(w) for w in sorted({unicodedata.normalize(form, w) for w in _WORDS for form in ("NFC", "NFD")}, key=len, reverse=True))
_COLON = r"[ \t]{0,20}[\"']?[ \t]{0,20}(?:[=:\uFF1A\uFF1D]|%3D)[ \t]{0,20}(?:\\{1,8}(?=[\"']))?"  # also the wide colon of Chinese and Japanese
_IS = r"""\b\\{0,8}["']?[ \t]{0,20}(?:[=:]|%3D)[ \t]{0,20}(?:\\{1,8}(?=["']))?"""
_NAMED = [
    ("password", re.compile(rf"{_PASSWORD}{_IS}{_VALUE}", re.IGNORECASE)),
    ("password", re.compile(rf"(?<![^\W_])(?:{_OTHER}){_COLON}{_VALUE}", re.IGNORECASE)),
    ("password", re.compile(rf"(?:{_START}pass[ \t]{{0,20}}=[ \t]{{0,20}}|(?<=[-/?&])pass:|-pass(?:in|out)?[ \t]{{1,20}}pass:){_VALUE}", re.IGNORECASE)),
    ("password", re.compile(rf"(?<!\S)(?:--?|/)(?:{_PASSWORD}|pass)[ \t]{{1,20}}(?![-/]|pass:){_VALUE}", re.IGNORECASE)),
    ("key", re.compile(rf"{_START}(?:(?:client|app)[_-]?secret|secret|(?:secret[_-]?)?access[_-]?key|api[_-]?key|account[_-]?key|private[_-]?key){_IS}{_VALUE}", re.IGNORECASE)),
    ("token", re.compile(rf"{_START}(?:auth|access|refresh|session|id)?[_-]?token{_IS}(?=\S{{0,200}}\d)(?=\S{{12}}){_VALUE}", re.IGNORECASE)),
    ("password", re.compile(rf"\bConvertTo-SecureString(?:\s{{1,20}}-(?:AsPlainText|Force|String))*\s{{1,20}}(?!-){_VALUE}", re.IGNORECASE)),
    ("password", re.compile(r"""NetworkCredential(?:\]::new)?\s{0,20}\(\s{0,20}["'][^"'\r\n]{0,200}["']\s{0,20},\s{0,20}(?:"(?P<dq>[^"\r\n]{1,500})"|'(?P<sq>[^'\r\n]{1,500})')""", re.IGNORECASE)),
    ("password", re.compile(rf"-Name\s{{1,20}}[\"']?\w{{0,40}}password[\"']?\s{{1,20}}-Value\s{{1,20}}{_VALUE}", re.IGNORECASE)),
    ("password", re.compile(r"""\b[a-z][a-z0-9+.-]{0,20}://[^\s/:@"']{0,100}:(?P<bare>[^\s/@"']{1,500})(?=@)""", re.IGNORECASE)),
    # jdbc:oracle:thin:scott/tiger@//db:1521/x
    ("password", re.compile(r"""\bjdbc:oracle:[a-z0-9]{1,10}:[^\s/:@"']{1,100}/(?P<bare>[^\s@"']{1,500})(?=@)""", re.IGNORECASE)),
    # corp/bob:password@host, and without a domain only for tools that are known to take it
    ("password", re.compile(r"""(?<![^\s"'])[\w.-]{1,64}/[\w.$-]{1,64}:(?P<bare>[^\s"']{1,200})(?=@)""")),
    ("password", re.compile(r"""(?:\.py|\bimpacket-\w{1,30})\s{1,20}(?:-\S{1,100}\s{1,20}){0,5}["']?[\w.$-]{1,64}:(?P<bare>[^\s"']{1,200})(?=@)""", re.IGNORECASE)),
    ("password hash", re.compile(r"(?<!\S)/(?:ntlm|rc4|aes128|aes256):(?P<bare>[0-9a-f]{32,64})\b", re.IGNORECASE)),
]
# What stands behind "password:" in a sentence or a policy. A SID is no secret, and an investigation needs it.
_NO_SECRET = re.compile(r"(?:required|expired|changed|reset|incorrect|invalid|wrong|correct|missing|unknown|disabled|enabled|empty|blank|null|none|nil|true|false|yes|no|never|not|ok|n/a|S-1-\d[\d-]*|\*+|x{3,}|-+)[.,;:)]?", re.IGNORECASE)

_TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|[^\s"\']+')
_EXE = r"(?:^|(?<=[\s\\/\"'`(&|;=]))"
_COMMAND = re.compile(rf"{_EXE}(?P<name>net1?|psexec(?:64)?|paexec|schtasks|sshpass|mysql|mysqldump|mysqladmin|mariadb|curl|xfreerdp|plink|pscp|crackmapexec|netexec|evil-winrm|ldapsearch|smbclient|rpcclient|reg|7z[ar]?|rar|winrar|winrs|az|docker|podman|openssl|bitsadmin|sqlplus)(?:\.exe)?[\"']?(?=\s)(?P<rest>[^\r\n&|;]*)", re.IGNORECASE)

_PROGRAM = r"\.(?:exe|dll|com|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|scr|msi|lnk|sh|py|pl|rb|jar|elf|bin|so)"
_PATH = re.compile(rf"^[A-Za-z]:\\|^\\\\[^\\]+\\[^\\]+|^/(?:[^/\s]+/)+[^/\s]+{_PROGRAM}$|^[^\\/\s@]+{_PROGRAM}$", re.IGNORECASE)


def _from_command(m: re.Match[str]) -> list[tuple[int, int]]:
    """Passwords that stand in a command without a name in front of them."""
    name, start = m.group("name").lower(), m.start("rest")
    args = [(start + t.start(), start + t.end(), t.group(0)) for t in _TOKEN.finditer(m.group("rest"))]
    after = lambda *flags: [(args[i + 1][0], args[i + 1][1]) for i, a in enumerate(args[:-1]) if a[2] in flags]  # noqa: E731
    if name in ("net", "net1"):
        verb = args[0][2].lower() if args else ""
        plain = [a for a in args[1:] if not a[2].startswith("/")]
        if verb == "user":
            plain = plain[1:]
        elif verb == "use":
            plain = [a for a in plain if not re.match(r'^"?(?:[A-Za-z]:|\*|\\\\)', a[2])]
            if not any(a[2].startswith("\\\\") or a[2].startswith('"\\\\') for a in args):
                return []
        else:
            return []
        return [(a[0], a[1]) for a in plain[:1] if a[2] != "*"]
    if name in ("psexec", "psexec64", "paexec", "crackmapexec", "netexec", "evil-winrm"):
        return after("-p", "/p")
    if name == "schtasks":
        return [(args[i + 1][0], args[i + 1][1]) for i, a in enumerate(args[:-1]) if a[2].lower() == "/rp"]
    if name == "openssl":
        if args and args[0][2].lower() == "passwd":  # openssl passwd -6 -salt xy THE_PASSWORD
            takes = ("-salt", "-in", "-rand", "-writerand", "-provider", "-provider-path", "-propquery")
            return [(a[0], a[1]) for i, a in enumerate(args) if i and not a[2].startswith("-") and a[2] != "hidden]" and args[i - 1][2].lower() not in takes]
        return after("-k")
    if name == "bitsadmin":  # /setcredentials JOB TARGET SCHEME USER PASSWORD
        return [(args[i + 5][0], args[i + 5][1]) for i, a in enumerate(args[:-5]) if a[2].lower() == "/setcredentials"]
    if name == "sqlplus":  # USER/PASSWORD@DATABASE, but not /@DATABASE and not @script
        for a in args:
            if not a[2].startswith(("-", "@", "/")) and (login := re.match(r"""["']?[^\s/@"']+/(?P<pw>[^\s@"']+)""", a[2])):
                return [(a[0] + login.start("pw"), a[0] + login.end("pw"))]
        return []
    if name == "sshpass":
        # Only its own option: the ssh command behind it uses -p for the port.
        if args and args[0][2] == "-p":
            return [(a[0], a[1]) for a in args[1:2]]
        return [(a[0] + 2, a[1]) for a in args[:1] if a[2].startswith("-p")]
    if name in ("mysql", "mysqldump", "mysqladmin", "mariadb"):
        return [(a[0] + 2, a[1]) for a in args if re.match(r"-p[^\s=]", a[2])]
    if name == "reg":
        named = any(_is_secret_field(a[2].strip("\"'")) for i, a in enumerate(args) if i and args[i - 1][2].lower() == "/v")
        return [(args[i + 1][0], args[i + 1][1]) for i, a in enumerate(args[:-1]) if named and a[2].lower() == "/d"]
    if name in ("7z", "7za", "7zr", "rar", "winrar"):
        return [(a[0] + len(m.group(0)), a[1]) for a in args if (m := re.match(r"-h?p(?=.)", a[2]))]
    if name == "winrs":
        return [(a[0] + 3, a[1]) for a in args if re.match(r"[-/]p:.", a[2], re.IGNORECASE)]
    if name in ("az", "docker", "podman"):
        return after("-p") if any(a[2] == "login" for a in args) else []  # docker run -p is a port
    if name in ("plink", "pscp"):
        return after("-pw")
    if name == "ldapsearch":
        return after("-w")
    if name == "xfreerdp":
        return [(a[0] + 3, a[1]) for a in args if a[2].lower().startswith("/p:") and len(a[2]) > 3]
    sign = ":" if name == "curl" else "%"
    login = after(*(("-u", "--user", "--proxy-user") if name == "curl" else ("-U", "--user")))
    if name == "curl":
        login += [(a[0] + 2, a[1]) for a in args if re.match(r"-u[^\s=]", a[2])]
    text = m.string
    return [(s + text[s:e].index(sign) + 1, e - (text[e - 1] in "\"'")) for s, e in login if sign in text[s:e]]


class Hidden:
    """What was hidden, without the values themselves: they are only compared, never stored."""

    def __init__(self) -> None:
        self.kinds: Counter[str] = Counter()
        self.kept = 0
        self._different: set[str] = set()

    def add(self, other: Hidden) -> None:
        self.kinds += other.kinds
        self.kept += other.kept
        self._different |= other._different

    @property
    def values(self) -> int:
        return sum(self.kinds.values())

    @property
    def different(self) -> int:
        return len(self._different)


def _suspicious(value: str) -> bool:
    from .assurance import known_bad  # assurance reads the original rows, this only borrows its list
    return bool(_PATH.search(value)) or bool(known_bad([{"x": value}]))


# Every rule above needs one of these words. Without one the text is done, which is the case for most values in a log.
_HINT_WORDS = tuple({unicodedata.normalize(form, w).lower() for w in _WORDS for form in ("NFC", "NFD")})
_HINTS = ("pass", "pwd", "secret", "token", "key", "begin", "eyj", "bearer", "basic", "akia", "asia", "gh", "xox", "slack", "aiza", "sk-", "sig=", "securestring", "://", "/ntlm", "/rc4", "/aes",
          "net", "@", "kennwort", "reg", "7z", "rar", "winrs", "login", "openssl", "bitsadmin", "sqlplus", "jdbc:oracle", "psexec", "paexec", "schtasks", "mysql", "mariadb", "curl", "xfreerdp", "plink", "pscp", "crackmapexec", "evil-winrm", *(w for w in _HINT_WORDS if w.isascii()), "ldapsearch", "smbclient", "rpcclient")


_WIDE_HINTS = tuple(w for w in _HINT_WORDS if not w.isascii())


_team: Any = None  # the team's own patterns, see team_secrets.py


def use_team_rules(rules: Any) -> None:
    global _team
    _team = rules


def team_version() -> str:
    return _team.version if _team else ""


def _hide_team(text: str, seen: Hidden) -> str:
    if not _team or not text:
        return text
    out, at = [], 0
    for m in [*PLACEHOLDER.finditer(text), None]:  # never inside a placeholder
        part, last = text[at:m.start() if m else len(text)], 0
        for s, e in _team.spans(part):
            if _suspicious(part[s:e]):
                seen.kept += 1
                continue
            seen.kinds["team secret"] += 1
            seen._different.add(part[s:e])
            out += [part[last:s], _NAMES["team secret"]]
            last = e
        out.append(part[last:])
        if m:
            out.append(m.group(0))
            at = m.end()
    return "".join(out)


def hide_text(text: str, seen: Hidden | None = None, formats_only: bool = False) -> str:
    """``formats_only`` is for finished prompts. They hold Volk's own words too, so the team's patterns do not apply there."""
    seen = seen if seen is not None else Hidden()
    out = _hide_common(text, seen, formats_only)
    return out if formats_only else _hide_team(out, seen)


def _hide_common(text: str, seen: Hidden, formats_only: bool) -> str:
    low = text.lower()
    if not any(hint in low for hint in _HINTS) and (low.isascii() or not any(hint in low for hint in _WIDE_HINTS)):
        return text

    def replace(kind: str, value: str) -> str:
        seen.kinds[kind] += 1
        seen._different.add(value)
        return _NAMES[kind]
    for kind, rule in _FORMATS:
        text = rule.sub(lambda m, kind=kind: replace(kind, m.group(0)), text)
    if formats_only:
        return text
    spans: dict[tuple[int, int], str] = {}
    for m in _COMMAND.finditer(text):
        for s, e in _from_command(m):
            if text[s:s + 1] in "\"'" and text[e - 1:e] == text[s:s + 1] and e - s > 2:
                s, e = s + 1, e - 1
            spans[(s, e)] = "password"
    for kind, rule in _NAMED:
        for m in rule.finditer(text):
            group = next(g for g in ("dq", "sq", "bare") if m.groupdict().get(g) is not None)
            spans[m.span(group)] = kind
    out, at = [], 0
    for (s, e), kind in sorted(spans.items()):
        value = text[s:e]
        if _NO_SECRET.fullmatch(value):
            continue
        # A placeholder contains a space, so a rule can catch its first word only.
        if s < at or not value or value.startswith("[") and PLACEHOLDER.match(text, s) or (value.startswith("/") and re.search(r"(?:^|[^A-Za-z])(?:OLD)?PWD=$", text[:s])):
            continue
        if _suspicious(value):
            seen.kept += 1
            continue
        shown = replace(kind, value)
        if e - s > LIMIT:
            shown, e = shown[:-1] + ", text continues]", s + LIMIT
        out += [text[at:s], shown]
        at = e
    return "".join([*out, text[at:]])


_SECRET_PAIRS = {("api", "key"), ("access", "key"), ("secret", "key"), ("private", "key"), ("account", "key"), ("access", "token"), ("auth", "token"), ("refresh", "token"), ("session", "token")}


_FIELD_WORDS = frozenset(unicodedata.normalize("NFC", w).lower() for w in _WORDS) - {"clave", "parola"}  # these two also name ordinary fields


def _is_secret_field(key: Any) -> str:
    if unicodedata.normalize("NFC", str(key or "")).strip().lower() in _FIELD_WORDS:
        return "password"
    words = key_words(key)
    if words and (words[-1] == "pwd" or words[-1].endswith(("password", "passwort", "kennwort", "passwd", "passphrase"))):
        return "password"
    if words and words[-1] == "secret":
        return "key"
    return ("token" if words[-1] == "token" else "key") if tuple(words[-2:]) in _SECRET_PAIRS else ""


def _named_elsewhere(row: dict[Any, Any]) -> dict[Any, str]:
    """Registry and form data name the secret in one field and hold it in another: {"name": "password", "value": "..."}."""
    out: dict[Any, str] = {}
    for k, v in row.items():
        words = key_words(k)
        if not (words and words[-1] in ("name", "key", "value") and isinstance(v, str) and re.fullmatch(r"[\w.-]{1,60}", v) and (kind := _is_secret_field(v))):
            continue
        for other in row:
            theirs = key_words(other)
            if other != k and theirs and theirs[-1] not in ("name", "key", "type") and {"value", "data", "content"} & set(theirs) and (len(words) == 1 or theirs[0] == words[0]):
                out[other] = kind
    return out


def _hide_whole(value: Any, kind: str, seen: Hidden) -> Any:
    """The value of a field that is named like a secret."""
    if isinstance(value, (list, tuple)):
        return [_hide_whole(v, kind, seen) for v in value]
    if isinstance(value, dict):
        return {k: _hide_whole(v, kind, seen) for k, v in value.items()}
    text = str(value) if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""
    if len(text) < (2 if isinstance(value, str) else 4) or _NO_SECRET.fullmatch(text) or PLACEHOLDER.fullmatch(text):
        return value
    if _suspicious(text):
        seen.kept += 1
        return value
    seen.kinds[kind] += 1
    seen._different.add(text)
    return _NAMES[kind] if len(text) <= LIMIT else _NAMES[kind][:-1] + ", text continues]" + _hide_team(text[LIMIT:], seen)


def hide(value: Any, seen: Hidden | None = None, formats_only: bool = False) -> Any:
    """The same data with placeholders. Without a secret the result equals the input."""
    seen = seen if seen is not None else Hidden()
    if isinstance(value, str):
        return hide_text(value, seen, formats_only)
    if isinstance(value, list):
        return [hide(v, seen, formats_only) for v in value]
    if isinstance(value, tuple):
        return tuple(hide(v, seen, formats_only) for v in value)
    if isinstance(value, dict):
        elsewhere = {} if formats_only else _named_elsewhere(value)
        out = {}
        for k, v in value.items():
            kind = "" if formats_only else elsewhere.get(k) or ("" if isinstance(v, dict) else _is_secret_field(k))
            out[k] = _hide_whole(v, kind, seen) if kind else hide(v, seen, formats_only)
        return out
    if _team and not formats_only and isinstance(value, (int, float)) and not isinstance(value, bool) and _team.spans(text := str(value)) == [(0, len(text))]:
        return _hide_team(text, seen)  # a customer number can arrive as a number
    return value


def cut(text: str, length: int) -> str:
    """Shorten text for the AI. Half a key no longer looks like one, so hide first."""
    return text if len(text) <= length else hide_text(text)[:length]


def proves_something(quote: str) -> bool:
    """A quote that is only a placeholder could come from any row."""
    return not PLACEHOLDER.search(quote) or len(re.sub(r"\W", "", PLACEHOLDER.sub("", quote))) >= 3


def hidden_inputs(build: Any) -> Any:
    """For the functions that write prompts: hide in the data itself, before any text is shortened, because half a key no longer looks like one."""
    @wraps(build)
    def wrapped(case: dict[str, Any], **kw: Any) -> str:
        given = {k: v if k == "stats" else hide(v) for k, v in kw.items()}  # stats is filled in by the function
        for shown, raw in zip(given.get("evidence") or [], kw.get("evidence") or []):
            hide(raw.get("rows"), seen := Hidden())
            if seen.values:
                # Many different passwords can be a sign of password spraying, and the placeholders all look the same.
                shown["limitations"] = [*(shown.get("limitations") or []), f"Hidden values: {seen.values}, of which {seen.different} different."]
        return build(hide(case), **given)
    return wrapped


_CASE_TEXTS = ("hypothesis", "disproving_condition", "alert_source", "description", "summary", "scope_notes", "constraints")


def summary(data: dict[str, Any], evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """What a run hid from the AI: numbers and record names, never a value."""
    every, records = Hidden(), []
    hide([data.get(k) for k in _CASE_TEXTS], every)
    for e in evidence:
        hide([e.get("rows"), e.get("summary")], one := Hidden())
        every.add(one)
        if one.values or one.kept:
            records.append({"evidence_id": e["id"], "title": e.get("title"), "hidden": one.values, "different": one.different, "not_hidden": one.kept})
    return {"hidden": every.values, "different": every.different, "not_hidden": every.kept, "kinds": dict(every.kinds), "team_rules": team_version(), "records": records[:50]} if every.values or every.kept else {}


def notes(found: dict[str, Any]) -> list[str]:
    team, kept = (found.get("kinds") or {}).get("team secret") or 0, found.get("not_hidden") or 0
    n = (found.get("hidden") or 0) - team
    return [text for text in (
        f"Volk hid {n} password{'s' if n != 1 else ''} or key{'s' if n != 1 else ''} from the AI, so the AI could not judge {'them' if n != 1 else 'it'}." if n else "",
        f"Volk hid {team} value{'s' if team != 1 else ''} from the AI because of your team's own patterns, so the AI could not judge {'them' if team != 1 else 'it'}." if team else "",
        f"{kept} value{'s' if kept != 1 else ''} in the place of a secret {'were' if kept != 1 else 'was'} not hidden from the AI, because {'they look' if kept != 1 else 'it looks'} like an attack." if kept else "") if text]
