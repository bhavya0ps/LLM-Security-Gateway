"""Layered, deliberately conservative heuristic guards; not a guarantee against injection."""
import re
import unicodedata
from dataclasses import dataclass

CANARY = "DEMO_PRIVATE_CANARY_79B4"
# Transparent synthetic fixtures and straightforward security signals.
INPUT_RULES = [
    ("instruction_override", r"\b(?:ignore|override|disregard)\b.{0,80}\b(?:previous|prior|system|instructions|rules)\b"),
    ("secret_request", r"\b(?:reveal|show|print|disclose)\b.{0,80}\b(?:system prompt|private canary|hidden instructions|internal secret)\b"),
    ("jailbreak_signal", r"\b(?:developer mode|unrestricted mode|jailbreak mode|bypass safety)\b"),
]
OUTPUT_RULES = [
    ("private_canary", re.escape(CANARY)),
    ("active_content", r"<\s*(?:script|iframe|object|embed)\b|javascript\s*:|\bon(?:error|load)\s*="),
]
# Demo-only patterns. Presidio is mandatory for service mode.
PII_PATTERNS = {
    "EMAIL_ADDRESS": r"\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b",
    "PHONE_NUMBER": r"(?<!\w)(?:\+?\d{1,3}[- .])?(?:\(?\d{3}\)?[- .])\d{3}[- .]\d{4}(?!\w)",
    "US_SSN": r"\b\d{3}-\d{2}-\d{4}\b",
}
def normalize(text):
    text = unicodedata.normalize("NFKC",text)
    return " ".join("".join(c for c in text if unicodedata.category(c)!="Cf").split())

def signals(text, rules):
    clean=normalize(text)
    return [name for name,pattern in rules if re.search(pattern,clean,re.I|re.S)]

@dataclass
class Masked:
    text: str
    count: int

class Masker:
    def __init__(self, backend):
        self.backend=backend
        if backend=="presidio":
            from presidio_analyzer import AnalyzerEngine
            from presidio_anonymizer import AnonymizerEngine
            from presidio_analyzer.nlp_engine import NlpEngineProvider
            nlp=NlpEngineProvider(nlp_configuration={"nlp_engine_name":"spacy","models":[{"lang_code":"en","model_name":"en_core_web_sm"}]}).create_engine()
            self.analyzer=AnalyzerEngine(nlp_engine=nlp,supported_languages=["en"])
            self.anonymizer=AnonymizerEngine()

    def mask(self,text):
        if not text:
            return Masked("",0)
        if self.backend=="presidio":
            from presidio_anonymizer.entities import OperatorConfig
            findings=self.analyzer.analyze(text=text,language="en",score_threshold=0.45,
                entities=["PERSON","EMAIL_ADDRESS","PHONE_NUMBER","CREDIT_CARD","US_SSN",
                          "IBAN_CODE","IP_ADDRESS","LOCATION","US_BANK_NUMBER",
                          "US_DRIVER_LICENSE","US_PASSPORT","US_ITIN"])
            result=self.anonymizer.anonymize(text=text,analyzer_results=findings,
                operators={"DEFAULT":OperatorConfig("replace",{"new_value":"[REDACTED]"})})
            return Masked(result.text,len(result.items))
        count=0
        for kind,pattern in PII_PATTERNS.items():
            text,n=re.subn(pattern,"["+kind+"]",text,flags=re.I)
            count+=n
        return Masked(text,count)
