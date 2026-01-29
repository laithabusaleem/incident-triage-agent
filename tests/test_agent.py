import pytest
from src.agent import TriageAgent

def test_agent_prompt_format():
    agent = TriageAgent()
    result = agent.prompt.format(
        log="Suspicious PowerShell execution",
        severity="HIGH",
        category="Malware Execution",
        confidence=0.95,
        indicators={"ips": ["10.0.0.1"], "processes": ["powershell.exe"]},
    )
    assert "Suspicious PowerShell execution" in result
    assert "SEVERITY:" in result
    assert "CATEGORY:" in result
    assert "CONFIDENCE:" in result
