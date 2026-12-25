import ipaddress
import json
import re
from typing import Any, Dict, List

ANSI_ESCAPE = re.compile(
    r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)?"  # OSC, e.g. set window title
    r"|\[[0-?]*[ -/]*[@-~]"  # CSI, e.g. colours, clear screen
    r"|[@-Z\\^_])"
)
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

IP_CANDIDATE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL = re.compile(r"https?://[^\s'\"<>\\^`{|}]+", re.I)
HASH = re.compile(
    r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b"
)
NAME_TOKEN = re.compile(r"[A-Za-z0-9._-]+")
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)
TOP_LEVEL = re.compile(r"[a-z]{2,63}", re.I)
# File extensions that look like a top-level domain but are not one.
FILE_EXTENSIONS = {
    "bat", "cfg", "cmd", "conf", "dat", "dll", "doc", "docx", "exe", "ini", "json",
    "log", "msi", "pdf", "sys", "tmp", "txt", "vbs", "xls", "xlsx", "xml",
}  # fmt: skip


def printable(text: str) -> str:
    """Remove escape sequences and control characters, keeping tabs and newlines."""
    return CONTROL_CHARS.sub("", ANSI_ESCAPE.sub("", text))


def _is_ip(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def _is_domain(text: str) -> bool:
    *labels, top_level = text.split(".")
    return (
        len(text) <= 253
        and bool(labels)
        and bool(TOP_LEVEL.fullmatch(top_level))
        and top_level.lower() not in FILE_EXTENSIONS
        and all(DOMAIN_LABEL.fullmatch(label) for label in labels)
    )


def _trim_url(url: str) -> str:
    """Drop punctuation that belongs to the surrounding text."""
    unmatched = url.count(")") - url.count("(")
    end = len(url)
    while end and (url[end - 1] in ".,;:!?" or (url[end - 1] == ")" and unmatched > 0)):
        unmatched -= url[end - 1] == ")"
        end -= 1
    return url[:end]


def extract_indicators(text: str) -> Dict[str, List[str]]:
    """Find candidate indicators.

    Splits into tokens before validating, so time grows linearly with the input. One
    regex per indicator backtracked for minutes on crafted lines.
    """
    tokens = {token.strip(".-_") for token in NAME_TOKEN.findall(text)}
    return {
        "ips": sorted({ip for ip in IP_CANDIDATE.findall(text) if _is_ip(ip)}),
        "domains": sorted({t for t in tokens if _is_domain(t)}),
        "processes": sorted(
            {t for t in tokens if t.lower().endswith(".exe") and len(t) <= 255}
        ),
        "urls": sorted({_trim_url(url) for url in URL.findall(text)}),
        "hashes": sorted(set(HASH.findall(text))),
    }


def _flatten_json(data: Any) -> str:
    """One "key: value" line per leaf, with JSON escapes decoded."""
    lines = []
    stack = [("", data)]
    while stack:
        key, value = stack.pop()
        if isinstance(value, dict):
            stack.extend(reversed([(str(k), v) for k, v in value.items()]))
        elif isinstance(value, list):
            stack.extend((key, item) for item in reversed(value))
        else:
            lines.append(f"{key}: {value}" if key else str(value))
    return "\n".join(lines)


class LogParser:
    """Parse and normalize security logs."""

    @staticmethod
    def parse(log_text: str) -> Dict:
        """Parse as JSON when it is JSON, otherwise as free text."""
        if log_text.lstrip().startswith(("{", "[")):
            return LogParser.parse_json_alert(log_text)
        return LogParser.parse_generic(log_text)

    @staticmethod
    def parse_windows_event(log_text: str) -> Dict:
        """Parse Windows Event Log format."""
        parsed = {
            "raw": log_text,
            "event_id": None,
            "level": None,
            "source": None,
            "extracted_fields": extract_indicators(log_text),
        }

        event_id_match = re.search(r"Event ID[:\s]+(\d+)", log_text, re.I)
        if event_id_match:
            parsed["event_id"] = event_id_match.group(1)

        level_match = re.search(
            r"Level[:\s]+(Error|Warning|Information|Critical)", log_text, re.I
        )
        if level_match:
            parsed["level"] = level_match.group(1)

        source_match = re.search(r"Source[:\s]+([^\n]+)", log_text, re.I)
        if source_match:
            parsed["source"] = source_match.group(1).strip()

        return parsed

    @staticmethod
    def parse_json_alert(log_text: str) -> Dict:
        """Parse JSON-formatted alert. Invalid JSON is treated as free text."""
        try:
            data = json.loads(log_text)
        except (ValueError, RecursionError):
            data = None

        parsed = LogParser.parse_generic(
            log_text if data is None else _flatten_json(data)
        )
        parsed["raw"] = log_text
        parsed["json_data"] = data
        return parsed

    @staticmethod
    def clean_text(log_text: str) -> str:
        """Remove noise and normalize log text."""
        return re.sub(r"\s+", " ", printable(log_text)).strip()

    @staticmethod
    def parse_generic(log_text: str) -> Dict:
        """Generic parsing for unstructured logs."""
        return {
            "raw": log_text,
            "cleaned_text": LogParser.clean_text(log_text),
            "extracted_fields": extract_indicators(printable(log_text)),
        }
