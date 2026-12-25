import sys

import click

from src.agent import TriageAgent
from src.classifier import Classifier
from src.config import OPENAI_API_KEY
from src.parser import LogParser, printable


@click.command()
@click.option(
    "--file",
    "-f",
    type=click.File("r", encoding="utf-8", errors="replace"),
    help="Log file to triage (optional, else stdin)",
)
@click.option("--no-ai", is_flag=True, help="Rules only; send nothing to OpenAI")
def main(file, no_ai):
    """Incident / Log Triage AI Agent CLI."""
    if file:
        log_text = file.read()
    else:
        if sys.stdin.isatty():
            click.echo("Paste log or alert (Ctrl+D, or Ctrl+Z then Enter, to submit):")
        log_text = sys.stdin.read()
    if not log_text.strip():
        click.echo("No input provided.", err=True)
        sys.exit(1)

    parsed = LogParser.parse(log_text)
    cleaned_text = parsed["cleaned_text"]
    indicators = parsed["extracted_fields"]
    severity, confidence = Classifier.classify(cleaned_text)
    category = Classifier.extract_category(cleaned_text)

    # Printed by the tool itself, so text inside the log cannot make the model change it.
    click.echo(f"SEVERITY: {severity.value.upper()} (rules)")
    click.echo(f"CATEGORY: {category}")
    click.echo(f"CONFIDENCE: {confidence:.2f}")
    for name, values in indicators.items():
        if values:
            click.echo(f"{name.upper()}: {', '.join(values)}")

    if no_ai:
        return
    if not OPENAI_API_KEY:
        click.echo("\nAI analysis skipped: OPENAI_API_KEY is not set.", err=True)
        return

    try:
        result = TriageAgent().analyze(
            log=cleaned_text,
            severity=severity.value.upper(),
            category=category,
            confidence=confidence,
            indicators=indicators,
        )
    except Exception as e:
        click.echo(f"\nAI analysis failed: {printable(str(e))}", err=True)
        sys.exit(2)
    click.echo("\n--- AI analysis (check before acting; the log may try to mislead it) ---")
    click.echo(printable(result))


if __name__ == "__main__":
    main()
