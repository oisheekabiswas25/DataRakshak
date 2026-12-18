
from app.recognizers.indian_pii_detector import analyze_text
from app.database.vault import TokenVault


class PrivacyEngine:

    def __init__(self, vault=None):
        self.vault = vault if vault is not None else TokenVault()

    # Only these PII types should be protected
    SENSITIVE_ENTITIES = {
        "IN_AADHAAR": "AADHAAR_REDACTED",
    "IN_PAN": "PAN_REDACTED",
    "IN_GSTIN": "GSTIN_REDACTED",
    "IN_BANK_ACCOUNT": "BANK_ACCOUNT_REDACTED",
    "IN_DL": "DRIVING_LICENSE_REDACTED",
    "IN_PHONE": "PHONE_REDACTED",
    "EMAIL_ADDRESS": "EMAIL_REDACTED",
    }

    def process(self, text, action="redact"):

        if not isinstance(text, str):
            raise TypeError("Input must be a string")

        allowed_actions = ["allow", "redact", "block", "tokenize"]

        if action not in allowed_actions:
            raise ValueError("Invalid privacy action")

        # Detect PII
        all_detections = analyze_text(text)

        # Exclude PERSON and all entities not configured for protection
        detections = [
            item for item in all_detections
            if item["entity_type"].upper() in self.SENSITIVE_ENTITIES
        ]

        safe_detections = [
            {
                "entity_type": item["entity_type"],
                "start": item["start"],
                "end": item["end"],
                "score": item["score"]
            }
            for item in detections
        ]

        # ALLOW
        if action == "allow":
            return {
                "status": "allowed",
                "text": text,
                "detections": safe_detections
            }

        # BLOCK
        if action == "block":
            if detections:
                return {
                    "status": "blocked",
                    "text": None,
                    "detections": safe_detections
                }

            return {
                "status": "allowed",
                "text": text,
                "detections": []
            }

        # REDACT
        if action == "redact":

            protected_text = text

            for item in sorted(
                detections,
                key=lambda x: x["start"],
                reverse=True
            ):
                entity_type = item["entity_type"].upper()
                placeholder = (
                    f"<{self.SENSITIVE_ENTITIES[entity_type]}>"
                )

                protected_text = (
                    protected_text[:item["start"]]
                    + placeholder
                    + protected_text[item["end"]:]
                )

            return {
                "status": "protected",
                "text": protected_text,
                "detections": safe_detections
            }

        # TOKENIZE
        if action == "tokenize":

            protected_text = text
            previous_start = len(text) + 1
            token_count = 0

            for item in sorted(
                detections,
                key=lambda x: x["start"],
                reverse=True
            ):
                start = item["start"]
                end = item["end"]

                if end > previous_start:
                    continue

                original_value = text[start:end]
                entity_type = item["entity_type"]

                token = self.vault.store(
                    original_value,
                    entity_type
                )

                protected_text = (
                    protected_text[:start]
                    + token
                    + protected_text[end:]
                )

                previous_start = start
                token_count += 1

            return {
                "status": "tokenized",
                "text": protected_text,
                "detections": safe_detections,
                "token_count": token_count
            }


if __name__ == "__main__":

    engine = PrivacyEngine()

    sample = """
    Name: Aanya Mehta
    Aadhaar: 2345 6789 0123
    PAN: ABCDE1234F
    Bank Account: 9900000000000050
    Driving Licence: DL202010000050
    """

    result = engine.process(sample, action="redact")

    print("Status:", result["status"])
    print("Protected Output:")
    print(result["text"])
    print("Detected Entities:", len(result["detections"]))
