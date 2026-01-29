import sys
import click
from src.parser import LogParser
from src.classifier import Classifier, Severity
from src.agent import TriageAgent

@click.command()
@click.option('--file', '-f', type=click.File('r'), help='Log file to triage (optional, else stdin)')
def main(file):
    """Incident / Log Triage AI Agent CLI."""
    print("Incident / Log Triage AI Agent\nPaste log or alert (Ctrl+D or Ctrl+Z then Enter to submit):\n")
    if file:
        log_text = file.read()
    else:
        log_text = sys.stdin.read()
    if not log_text.strip():
        print("No input provided.")
        sys.exit(1)

    # Try to parse as JSON, else generic
    if log_text.strip().startswith('{'):
        parsed = LogParser.parse_json_alert(log_text)
    else:
        parsed = LogParser.parse_generic(log_text)

    cleaned_text = parsed.get('cleaned_text', log_text)
    indicators = parsed.get('extracted_fields', {})

    severity, confidence = Classifier.classify(cleaned_text, indicators)
    category = Classifier.extract_category(cleaned_text)

    agent = TriageAgent()
    print("\nAnalyzing...\n")
    result = agent.analyze(
        log=cleaned_text,
        severity=severity.value.upper(),
        category=category,
        confidence=confidence,
        indicators=indicators,
    )
    print(result)
    print("---\nEnter next log:")

if __name__ == "__main__":
    main()
