import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).parent.parent
load_dotenv(BASE_DIR / ".env")

OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL") or "gpt-3.5-turbo"
MAX_TOKENS = 1000
TEMPERATURE = 0.5

# Longest log text sent to the model. The rules always see the whole log.
MAX_PROMPT_CHARS = 20_000
