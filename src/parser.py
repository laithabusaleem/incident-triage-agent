import re
from typing import Dict, List


class LogParser:
    """Parse and normalize security logs."""

    @staticmethod
    def parse_windows_event(log_text: str) -> Dict:
        """Parse Windows Event Log format."""
        parsed = {
            "raw": log_text,
            "event_id": None,
            "level": None,
            "source": None,
            "timestamp": None,
            "message": None,
            "extracted_fields": {},
        }

        # Extract common Windows Event fields
        event_id_match = re.search(r"Event ID[:\s]+(\d+)", log_text, re.I)
        if event_id_match:
            parsed["event_id"] = event_id_match.group(1)

        level_match = re.search(r"Level[:\s]+(Error|Warning|Information|Critical)", log_text, re.I)
        if level_match:
            parsed["level"] = level_match.group(1)

        source_match = re.search(r"Source[:\s]+([^\n]+)", log_text, re.I)
        if source_match:
            parsed["source"] = source_match.group(1).strip()

        # Extract IPs, domains, processes
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", log_text)
        parsed["extracted_fields"]["ips"] = list(set(ips))

        domains = re.findall(
            r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b", log_text, re.I
        )
        parsed["extracted_fields"]["domains"] = list(set(domains))

        processes = re.findall(r"[A-Za-z0-9_\-\.]+\.exe", log_text, re.I)
        parsed["extracted_fields"]["processes"] = list(set(processes))

        # Extract URLs
        urls = re.findall(r"http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+",
                         log_text)
        parsed["extracted_fields"]["urls"] = list(set(urls))

        return parsed

    @staticmethod
    def parse_json_alert(log_text: str) -> Dict:
        """Parse JSON-formatted alert."""
        import json

        parsed = {
            "raw": log_text,
            "json_data": None,
            "extracted_fields": {},
        }

        try:
            parsed["json_data"] = json.loads(log_text)
        except json.JSONDecodeError:
            parsed["json_data"] = None

        # Extract fields mentioned in raw text
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", log_text)
        parsed["extracted_fields"]["ips"] = list(set(ips))

        domains = re.findall(
            r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b", log_text, re.I
        )
        parsed["extracted_fields"]["domains"] = list(set(domains))

        return parsed

    @staticmethod
    def clean_text(log_text: str) -> str:
        """Remove noise and normalize log text."""
        # Remove extra whitespace
        log_text = re.sub(r"\s+", " ", log_text)
        # Remove ANSI escape codes
        log_text = re.sub(r"\x1b\[[0-9;]*m", "", log_text)
        return log_text.strip()

    @staticmethod
    def parse_generic(log_text: str) -> Dict:
        """Generic parsing for unstructured logs."""
        parsed = {
            "raw": log_text,
            "cleaned_text": LogParser.clean_text(log_text),
            "extracted_fields": {},
        }

        # Extract common indicators
        ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", log_text)
        parsed["extracted_fields"]["ips"] = list(set(ips))

        domains = re.findall(
            r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b", log_text, re.I
        )
        parsed["extracted_fields"]["domains"] = list(set(domains))

        processes = re.findall(r"\b[A-Za-z0-9_\-]+\.exe\b", log_text, re.I)
        parsed["extracted_fields"]["processes"] = list(set(processes))

        urls = re.findall(
            r"http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+",
            log_text,
        )
        parsed["extracted_fields"]["urls"] = list(set(urls))

        hashes = re.findall(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b", log_text)
        parsed["extracted_fields"]["hashes"] = list(set(hashes))

        return parsed
