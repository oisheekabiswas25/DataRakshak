
from __future__ import annotations

from typing import Any

from presidio_analyzer import (
    AnalyzerEngine,
    Pattern,
    PatternRecognizer,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


TECHNICAL_ALLOWLIST = [
    "DataRakshak", "RAG", "LLM", "AI", "ML", "API",
    "ChromaDB", "Presidio", "Ollama", "Python",
    "TensorFlow", "PyTorch", "SQL", "React",
    "FastAPI", "Docker", "Kubernetes",
]


CUSTOM_RECOGNIZERS = [

    PatternRecognizer(
        supported_entity="IN_AADHAAR",
        name="Indian Aadhaar recognizer",
        patterns=[
            Pattern(
                name="aadhaar_format",
                
                regex=r"\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b",
                score=0.85,
            )
        ],
        context=["aadhaar", "addhar", "aadhar", "adhar", "uid", "identity"],
    ),

    PatternRecognizer(
        supported_entity="IN_PAN",
        name="Indian PAN recognizer",
        patterns=[
            Pattern(
                name="pan_format",
                regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
                score=0.85,
            )
        ],
        context=["pan", "permanent account number", "tax"],
    ),

    PatternRecognizer(
        supported_entity="IN_GSTIN",
        name="Indian GSTIN recognizer",
        patterns=[
            Pattern(
                name="gstin_format",
                regex=r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b",
                score=0.85,
            )
        ],
        context=["gstin", "gst", "goods and services tax"],
    ),

    PatternRecognizer(
        supported_entity="IN_BANK_ACCOUNT",
        name="Indian bank account recognizer",
        patterns=[
            Pattern(
                name="bank_account_format",
                regex=r"\b\d(?:[ -]?\d){8,17}\b",
                score=0.70,
            )
        ],
        context=[
            "bank account",
            "account number",
            "account no",
            "bank a/c",
            "a/c number",
        ],
    ),

    PatternRecognizer(
        supported_entity="IN_DL",
        name="Indian Driving Licence recognizer",
        patterns=[
            Pattern(
                name="indian_dl_format",
                regex=r"(?<![A-Za-z0-9])(?-i:[A-Z]{2})[- ]?\d{2}[- ]?(?:\d{2}|\d{4})[- ]?\d{6,8}(?![A-Za-z0-9])",
                score=0.85,
            )
        ],
        context=[
            "driving licence",
            "driving license",
            "dl number",
            "licence number",
            "license number",
        ],
    ),

    PatternRecognizer(
        supported_entity="IN_PHONE",
        name="Indian mobile recognizer",
        patterns=[
            Pattern(
                name="indian_mobile",
                regex=r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)",
                score=0.75,
            )
        ],
        context=["phone", "mobile", "contact", "call"],
    ),
]


PROTECTED_ENTITIES = [
    "IN_AADHAAR",
    "IN_PAN",
    "IN_GSTIN",
    "IN_BANK_ACCOUNT",
    "IN_DL",
    "IN_PHONE",
    "EMAIL_ADDRESS",
]


REDACTION_OPERATORS = {
    "DEFAULT": OperatorConfig(
        "replace",
        {"new_value": "<REDACTED>"},
    ),
    "IN_AADHAAR": OperatorConfig(
        "replace",
        {"new_value": "<AADHAAR_REDACTED>"},
    ),
    "IN_PAN": OperatorConfig(
        "replace",
        {"new_value": "<PAN_REDACTED>"},
    ),
    "IN_GSTIN": OperatorConfig(
        "replace",
        {"new_value": "<GSTIN_REDACTED>"},
    ),
    "IN_BANK_ACCOUNT": OperatorConfig(
        "replace",
        {"new_value": "<BANK_ACCOUNT_REDACTED>"},
    ),
    "IN_DL": OperatorConfig(
        "replace",
        {"new_value": "<DRIVING_LICENSE_REDACTED>"},
    ),
    "IN_PHONE": OperatorConfig(
        "replace",
        {"new_value": "<PHONE_REDACTED>"},
    ),
    "EMAIL_ADDRESS": OperatorConfig(
        "replace",
        {"new_value": "<EMAIL_REDACTED>"},
    ),
}


def build_analyzer() -> AnalyzerEngine:

    nlp_configuration = {
        "nlp_engine_name": "spacy",
        "models": [
            {"lang_code": "en", "model_name": "en_core_web_sm"}
        ],
    }

    provider = NlpEngineProvider(
        nlp_configuration=nlp_configuration
    )

    analyzer = AnalyzerEngine(
        nlp_engine=provider.create_engine(),
        supported_languages=["en"],
    )

    for recognizer in CUSTOM_RECOGNIZERS:
        analyzer.registry.add_recognizer(recognizer)

    return analyzer


_ANALYZER = None
_ANONYMIZER = AnonymizerEngine()


def get_analyzer() -> AnalyzerEngine:

    global _ANALYZER

    if _ANALYZER is None:
        _ANALYZER = build_analyzer()

    return _ANALYZER


def analyze_text(text: str) -> list[dict[str, Any]]:

    if not isinstance(text, str):
        raise TypeError("text must be a string")

    results = get_analyzer().analyze(
        text=text,
        language="en",
        entities=PROTECTED_ENTITIES,
        allow_list=TECHNICAL_ALLOWLIST,
    )

    # Prefer specific PII types over generic bank-account matches
    priority = {
    "IN_AADHAAR": 5,
    "IN_PAN": 5,
    "IN_GSTIN": 5,
    "EMAIL_ADDRESS": 5,
    "IN_DL": 4,
    "IN_PHONE": 3,
    "IN_BANK_ACCOUNT": 1,
}

    selected = {}

    for item in results:

        key = (item.start, item.end)
        current = selected.get(key)

        if (
            current is None
            or priority.get(item.entity_type, 0)
            > priority.get(current.entity_type, 0)
        ):
            selected[key] = item

    # Remove partial overlaps, keeping the higher-priority detection
    ordered = sorted(
        selected.values(),
        key=lambda x: (
            -priority.get(x.entity_type, 0),
            x.start,
            -(x.end - x.start),
        ),
    )

    final_results = []
    occupied = []

    for item in ordered:

        overlaps = any(
            item.start < end and item.end > start
            for start, end in occupied
        )

        if overlaps:
            continue

        final_results.append(item)
        occupied.append((item.start, item.end))

    return [
        {
            "entity_type": item.entity_type,
            "start": item.start,
            "end": item.end,
            "score": round(float(item.score), 3),
            "text": text[item.start:item.end],
        }
        for item in sorted(final_results, key=lambda x: x.start)
    ]


def redact_text(text: str) -> str:

    if not isinstance(text, str):
        raise TypeError("text must be a string")

    detections = analyze_text(text)

    from presidio_analyzer import RecognizerResult

    analyzer_results = [
        RecognizerResult(
            entity_type=item["entity_type"],
            start=item["start"],
            end=item["end"],
            score=item["score"],
        )
        for item in detections
    ]

    result = _ANONYMIZER.anonymize(
        text=text,
        analyzer_results=analyzer_results,
        operators=REDACTION_OPERATORS,
    )

    return result.text


if __name__ == "__main__":

    sample = """
    Name: Aanya Mehta
    Aadhaar: 2345 6789 0123
    PAN: ABCDE1234F
    GSTIN: 22AAAAA0000A1Z5
    Bank Account: 9900000000000050
    Driving Licence: DL202010000050
    Mobile: 9876543210
    Email: demo@example.com
    """

    print("DETECTIONS")

    for detection in analyze_text(sample):
        print(detection)

    print("\nPROTECTED OUTPUT")
    print(redact_text(sample))
