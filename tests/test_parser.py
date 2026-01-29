import pytest
from src.parser import LogParser

def test_parse_windows_event():
    log = """
    Event ID: 4625
    Level: Error
    Source: Microsoft-Windows-Security-Auditing
    Message: An account failed to log on.
    IP Address: 10.0.0.1
    """
    parsed = LogParser.parse_windows_event(log)
    assert parsed["event_id"] == "4625"
    assert parsed["level"] == "Error"
    assert "10.0.0.1" in parsed["extracted_fields"]["ips"]


def test_parse_json_alert():
    log = '{"event": "malware", "ip": "192.168.1.5"}'
    parsed = LogParser.parse_json_alert(log)
    assert parsed["json_data"]["event"] == "malware"
    assert "192.168.1.5" in parsed["extracted_fields"]["ips"]


def test_parse_generic():
    log = "Suspicious process: powershell.exe from 172.16.0.2"
    parsed = LogParser.parse_generic(log)
    assert "powershell.exe" in parsed["extracted_fields"]["processes"]
    assert "172.16.0.2" in parsed["extracted_fields"]["ips"]
