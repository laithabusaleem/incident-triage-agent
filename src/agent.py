from langchain.chat_models import ChatOpenAI
from langchain.prompts import PromptTemplate
from src.config import OPENAI_API_KEY, LLM_MODEL, MAX_TOKENS, TEMPERATURE


class TriageAgent:
    """AI agent for incident triage and recommendations."""

    def __init__(self):
        self.llm = ChatOpenAI(
            openai_api_key=OPENAI_API_KEY,
            model_name=LLM_MODEL,
            temperature=TEMPERATURE,
            max_tokens=MAX_TOKENS,
        )
        self.prompt = PromptTemplate(
            input_variables=["log", "severity", "category", "confidence", "indicators"],
            template="""
You are a senior SOC analyst. Given the following security log or alert, severity, and extracted indicators, provide:
- A short AI summary of what happened
- Key indicators of compromise (IoCs)
- Recommended next actions (numbered list)
- Confidence score (0.0-1.0)

Log/Alert:
{log}

Severity: {severity}
Category: {category}
Confidence: {confidence}
Indicators: {indicators}

Respond in the following format:
SEVERITY: <severity>
CATEGORY: <category>
CONFIDENCE: <confidence>

Analysis:
<summary>

Indicators of Compromise:
<list>

Recommended Actions:
<numbered list>

Confidence: <confidence>
""",
        )

    def analyze(self, log: str, severity: str, category: str, confidence: float, indicators: dict) -> str:
        """Run LLM analysis and return formatted response."""
        prompt = self.prompt.format(
            log=log,
            severity=severity,
            category=category,
            confidence=round(confidence, 2),
            indicators=indicators,
        )
        response = self.llm.predict(prompt)
        return response
