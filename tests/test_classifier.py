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
