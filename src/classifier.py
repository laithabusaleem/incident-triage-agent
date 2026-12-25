import re
from enum import Enum
from typing import Tuple


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def contains(keyword: str, lower_text: str) -> bool:
    """Match a keyword, without finding short ones inside other words.

    As plain substrings, "rce" is in "source" and "brute force", and "c2" is in many
    file hashes. Longer keywords stay substrings so "GenericMalware" still matches.
    """
    if len(keyword) > 4:
        return keyword in lower_text
    end = r"(?![a-z0-9])" if len(keyword) <= 3 else ""  # "scan" also finds "scanning"
    return re.search(rf"(?<![a-z0-9]){re.escape(keyword)}{end}", lower_text) is not None


class Classifier:
    """Rule-based and heuristic severity classification."""

    CRITICAL_KEYWORDS = [
        "ransomware",
        "malware",
        "exploit",
        "privilege escalation",
        "lateral movement",
        "data exfiltration",
        "c2",
        "command and control",
        "remote code execution",
        "rce",
        "sql injection",
        "credential theft",
        "unauthorized access",
        "intrusion",
    ]

    HIGH_KEYWORDS = [
        "failed login",
        "brute force",
        "suspicious process",
        "unusual network",
        "credential attempt",
        "access denied",
        "policy violation",
        "detection",
    ]

    MEDIUM_KEYWORDS = [
        "warning",
        "configuration change",
        "audit",
        "permission change",
        "deleted",
        "failed",
    ]

    @staticmethod
    def classify(log_text: str) -> Tuple[Severity, float]:
        """Classify log severity and return confidence score."""
        lower_text = log_text.lower()
        confidence = 0.0

        # Check critical keywords
        for keyword in Classifier.CRITICAL_KEYWORDS:
            if contains(keyword, lower_text):
                return Severity.CRITICAL, min(1.0, 0.8 + len(keyword) / 100)

        # Check high keywords
        high_count = sum(1 for keyword in Classifier.HIGH_KEYWORDS if contains(keyword, lower_text))
        if high_count >= 2:
            return Severity.HIGH, min(1.0, 0.7 + high_count / 20)
        elif high_count == 1:
            confidence = 0.6

        # Check for suspicious patterns
        if "powershell" in lower_text and ("-nop" in lower_text or "-w hidden" in lower_text):
            return Severity.HIGH, 0.9

        if "cmd.exe" in lower_text and "net user" in lower_text:
            return Severity.HIGH, 0.85

        # Check medium keywords
        medium_count = sum(1 for keyword in Classifier.MEDIUM_KEYWORDS if contains(keyword, lower_text))
        if medium_count >= 2:
            confidence = max(confidence, 0.5)
        elif medium_count == 1:
            confidence = max(confidence, 0.3)

        # Determine severity based on confidence and presence of suspicious patterns
        if confidence >= 0.6:
            return Severity.HIGH, confidence
        elif confidence >= 0.4:
            return Severity.MEDIUM, confidence
        else:
            return Severity.LOW, confidence

    @staticmethod
    def extract_category(log_text: str) -> str:
        """Extract incident category from log."""
        lower_text = log_text.lower()

        categories = {
            "Malware Execution": ["malware", "trojan", "ransomware", "worm"],
            "Privilege Escalation": ["privilege escalation", "sudo", "admin", "nt authority\\system"],
            "Lateral Movement": ["lateral movement", "lateral", "psexec", "wmi"],
            "Data Exfiltration": ["exfiltration", "exfil", "data theft", "copy"],
            "C2 Communication": ["c2", "command and control", "beacon"],
            "Credential Theft": ["credential", "password", "token", "hash dump"],
            "Brute Force": ["brute force", "failed login", "login attempt"],
            "Exploitation": ["exploit", "vulnerability", "rce", "remote code"],
            "Network Reconnaissance": ["scan", "nmap", "port scan"],
            "Access Control": ["unauthorized access", "access denied", "permission"],
        }

        for category, keywords in categories.items():
            if any(contains(keyword, lower_text) for keyword in keywords):
                return category

        return "Unknown Incident"
