import pytest
from src.classifier import Classifier, Severity

def test_critical_classification():
    log = "Detected ransomware and privilege escalation attempt."
    severity, confidence = Classifier.classify(log)
    assert severity == Severity.CRITICAL
    assert confidence > 0.8

def test_high_classification():
    log = "Multiple failed login and brute force attempts detected."
    severity, confidence = Classifier.classify(log)
    assert severity == Severity.HIGH
    assert confidence >= 0.7

def test_low_classification():
    log = "User logged in successfully."
    severity, confidence = Classifier.classify(log)
    assert severity == Severity.LOW
    assert confidence < 0.5


@pytest.mark.parametrize(
    "log",
    ["User opened resource file", "Source IP: 10.0.0.1 logged in", "sha256 a1c2ff"],
)
def test_short_keywords_do_not_match_inside_words(log):
    assert Classifier.classify(log)[0] == Severity.LOW


@pytest.mark.parametrize(
    "log", ["RCE attempt", "beacon to C2.", "type=rce_attempt", "Win32.GenericMalware"]
)
def test_real_critical_terms_still_match(log):
    assert Classifier.classify(log)[0] == Severity.CRITICAL


def test_system32_path_is_not_privilege_escalation():
    log = r"C:\Windows\System32\notepad.exe started"
    assert Classifier.extract_category(log) == "Unknown Incident"
