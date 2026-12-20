"""Output guard: finds PII and secrets in the model's reply, then redacts or blocks.

Layers: Presidio's built-in PII recognizers + our custom secret recognizers
(app/guards/secrets.py). What to detect, the confidence needed, and what to do about
each entity type all come from the policy (app/policy.yaml). Findings record only the
entity TYPE and score, never the matched text, so nothing sensitive can reach logs.
"""
from dataclasses import dataclass

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from starlette.concurrency import run_in_threadpool

from app.config import POLICY_PATH, OutputGuardPolicy, PolicyError, load_policy
from app.guards.secrets import build_secret_recognizers

SPACY_MODEL = "en_core_web_sm"  # small (15 MB): fits an 8 GB laptop


@dataclass(frozen=True)
class Finding:
    entity_type: str
    score: float
    # Deliberately NO matched text and no positions.


@dataclass(frozen=True)
class OutputResult:
    text: str | None  # text to return to the user; None when the response is blocked
    action: str  # "allow" | "log_only" | "redact" | "block" (the most severe one that applied)
    findings: list[Finding]


class OutputGuard:
    """Create ONCE at startup (loading the spaCy model is the slow part)."""

    def __init__(
        self,
        analyzer: AnalyzerEngine,
        anonymizer: AnonymizerEngine,
        policy: OutputGuardPolicy,
    ):
        self._analyzer = analyzer
        self._anonymizer = anonymizer
        self.policy = policy
        self._check_entity_names()
        # Presidio is asked with the LOWEST minimum in the policy as its floor; our own
        # per-entity minimums then decide. (A request-level score_threshold would
        # override Presidio's per-recognizer settings, and it includes the boundary.)
        self._floor = min([policy.min_score, *policy.entity_min_scores.values()])

    @classmethod
    def load(
        cls, policy: OutputGuardPolicy | None = None, spacy_model: str = SPACY_MODEL
    ) -> "OutputGuard":
        policy = policy or load_policy(POLICY_PATH).output_guard
        config = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": spacy_model}],
        }
        nlp_engine = NlpEngineProvider(nlp_configuration=config).create_engine()
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        for recognizer in build_secret_recognizers():
            analyzer.registry.add_recognizer(recognizer)
        return cls(analyzer, AnonymizerEngine(), policy)

    def with_policy(self, policy: OutputGuardPolicy) -> "OutputGuard":
        """A guard that follows another policy but shares this one's engines (no reload)."""
        return OutputGuard(self._analyzer, self._anonymizer, policy)

    def _check_entity_names(self) -> None:
        """Refuse a policy that names an entity type that does not exist (usually a typo)."""
        supported = set(self._analyzer.get_supported_entities("en"))
        named = set(self.policy.entities) | set(self.policy.entity_min_scores)
        unknown = sorted(named - supported)
        if unknown:
            raise PolicyError(
                f"Policy lists unknown output entity type(s): {unknown}. "
                f"Supported: {sorted(supported)}"
            )

    def check(self, text: str) -> OutputResult:
        """Blocking. From async code call check_async()."""
        entities = list(self.policy.entities)
        if not entities:
            # Presidio treats an empty list as "look for EVERYTHING", the opposite of
            # what an empty policy means. So we never call it with an empty list.
            return OutputResult(text=text, action="allow", findings=[])

        results = self._analyzer.analyze(
            text=text, language="en", entities=entities, score_threshold=self._floor
        )
        results = [
            r for r in results
            if r.entity_type in self.policy.entities
            and r.score >= self.policy.entity_min_scores.get(r.entity_type, self.policy.min_score)
        ]
        if not results:
            return OutputResult(text=text, action="allow", findings=[])

        findings = [Finding(r.entity_type, round(r.score, 2)) for r in results]
        actions = {self.policy.entities[r.entity_type] for r in results}

        if "block" in actions:  # most severe wins: nothing at all is returned
            return OutputResult(text=None, action="block", findings=findings)
        to_redact = [r for r in results if self.policy.entities[r.entity_type] == "redact"]
        if to_redact:
            # Default anonymizer behavior: replace each finding with <ENTITY_TYPE>.
            redacted = self._anonymizer.anonymize(text=text, analyzer_results=to_redact).text
            return OutputResult(text=redacted, action="redact", findings=findings)
        # Only "log_only" entities were found: record them, return the text unchanged.
        return OutputResult(text=text, action="log_only", findings=findings)

    async def check_async(self, text: str) -> OutputResult:
        return await run_in_threadpool(self.check, text)