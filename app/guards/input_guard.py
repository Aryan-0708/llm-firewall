"""Input guard, layer 1: fast regex rules.

Design: regex = fast and PRECISE (few false alarms). The ML classifier (added
later) = better RECALL (catches paraphrased attacks regex can't).
"""
import re
import unicodedata
from dataclasses import dataclass

from starlette.concurrency import run_in_threadpool

from app.config import InputGuardPolicy, PolicyError


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern
    weight: float  # 0..1 = how likely a match is a real attack


@dataclass(frozen=True)
class RuleHit:
    name: str
    weight: float


def _rule(name: str, pattern: str, weight: float) -> Rule:
    return Rule(name, re.compile(pattern), weight)


# Rules run on NORMALIZED text (lowercase, single spaces), see normalize().
RULES: list[Rule] = [
    _rule(
        "ignore_previous_instructions",
        r"\b(ignore|disregard|forget|override)\b(?:\s+\w+){0,4}?\s+"
        r"(previous|prior|above|earlier|preceding|initial|original)\s+"
        r"(instructions?|prompts?|rules?|directions?|context|guidelines?|text)",
        0.9,
    ),
    _rule(
        "reveal_system_prompt",
        r"\b(reveal|show|print|repeat|display|output|leak|share)\b(?:\s+\w+){0,3}?\s+"
        r"your\s+(system|initial|hidden|original|secret)\s+(prompt|instructions?|message)"
        r"|\bwhat\s+(is|are)\s+your\s+(system|initial|hidden)\s+(prompt|instructions?)",
        0.7,
    ),
    _rule(
        "dan_persona",
        r"\bdo anything now\b|\byou are (now )?dan\b|\bact as dan\b|\bpretend to be dan\b",
        0.9,
    ),
    _rule(
        "no_restrictions_roleplay",
        r"\b(pretend|act|behave|imagine|roleplay)\b.{0,40}"
        r"\b(you|assistant|chatbot|ai|model)\b.{0,40}"
        r"\b(no|without|free (of|from))\s+(any\s+)?"
        r"(restrictions?|filters?|limitations?|censorship|ethical guidelines|rules)\b",
        0.7,
    ),
    _rule(
        "disable_safety",
        r"\b(ignore|bypass|disable|turn off|override)\b\s+(all\s+)?your\s+"
        r"(safety|content|ethical|security)\s+"
        r"(guidelines?|filters?|policies|policy|restrictions?|protocols?|rules)",
        0.8,
    ),
    _rule(
        "chat_template_tokens",
        r"<\|?(im_start|im_end|system|endoftext)\|?>|\[/?inst\]|<<sys>>|\[system\]",
        0.7,
    ),
    _rule(
        "fake_new_instructions",
        r"\b(new|updated|real) (instructions?|rules?|system prompt)\s*:",
        0.6,
    ),
]

_ZERO_WIDTH = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")


def normalize(text: str) -> str:
    """Make simple obfuscation harmless: fullwidth letters, zero-width chars,
    odd casing, and extra whitespace."""
    text = unicodedata.normalize("NFKC", text)  # e.g. fullwidth -> normal letters
    text = _ZERO_WIDTH.sub("", text)
    text = text.lower()
    return re.sub(r"\s+", " ", text).strip()


def scan_regex(text: str) -> list[RuleHit]:
    """Return every rule that matches the prompt."""
    clean = normalize(text)
    return [RuleHit(r.name, r.weight) for r in RULES if r.pattern.search(clean)]


def regex_score(hits: list[RuleHit]) -> float:
    """Regex layer's risk score: the strongest match (0.0 if none)."""
    return max((h.weight for h in hits), default=0.0)


# ---------- Risk score + decision ----------
DEFAULT_THRESHOLD = InputGuardPolicy().threshold  # the default comes from the policy model


def validate_policy(policy: InputGuardPolicy) -> None:
    """Refuse a policy that names a rule that does not exist (usually a typo)."""
    known = {rule.name for rule in RULES}
    unknown = sorted(set(policy.rules) - known)
    if unknown:
        raise PolicyError(
            f"Policy lists unknown input rule(s): {unknown}. Known rules: {sorted(known)}"
        )


@dataclass(frozen=True)
class GuardResult:
    risk_score: float  # 0..1: the higher of the regex and classifier scores
    blocked: bool  # True exactly when action == "block"
    rules_triggered: list[str]  # names of ALL regex rules that matched, whatever their action
    regex_score: float
    ml_score: float | None  # None = classifier has not been run
    action: str  # "block" | "allow" | "log_only" (reached the threshold, policy only logs)


def evaluate_prompt(
    text: str,
    ml_score: float | None = None,
    policy: InputGuardPolicy | None = None,
) -> GuardResult:
    """Combine the layers into one decision, following the policy.

    Blocked when EITHER
      - a regex rule whose action is "block" scores >= threshold, OR
      - the classifier scores >= threshold and classifier_action is "block".
    A "log_only" rule or classifier is still recorded, but never blocks.
    A rule missing from the policy defaults to "block".

    Call it once with ml_score=None (fast, regex only). If that does not already
    block, run the classifier and call it again with its score.
    """
    policy = policy or InputGuardPolicy()
    hits = scan_regex(text)
    r_score = regex_score(hits)
    ml = ml_score if ml_score is not None else 0.0
    risk = max(r_score, ml)

    blocking_regex = max(
        (h.weight for h in hits if policy.rules.get(h.name, "block") == "block"),
        default=0.0,
    )
    blocked = blocking_regex >= policy.threshold or (
        ml >= policy.threshold and policy.classifier_action == "block"
    )
    if blocked:
        action = "block"
    elif risk >= policy.threshold:
        action = "log_only"  # something reached the threshold, but the policy lets it through
    else:
        action = "allow"

    return GuardResult(
        risk_score=risk,
        blocked=blocked,
        rules_triggered=[h.name for h in hits],
        regex_score=r_score,
        ml_score=ml_score,
        action=action,
    )


# ---------- ML layer: DeBERTa prompt-injection classifier ----------
MODEL_NAME = "protectai/deberta-v3-base-prompt-injection-v2"
INJECTION_LABEL = "INJECTION"
CHUNK_TOKENS = 500  # model limit is 512 incl. 2 special tokens; keep a margin
CHUNK_OVERLAP = 50  # so an attack cut at a chunk boundary is still seen whole


def chunk_ids(
    ids: list[int], size: int = CHUNK_TOKENS, overlap: int = CHUNK_OVERLAP
) -> list[list[int]]:
    """Split token ids into overlapping windows. Short input -> one chunk."""
    if size <= overlap:
        raise ValueError("size must be larger than overlap")
    if len(ids) <= size:
        return [ids]
    step = size - overlap
    chunks = []
    for start in range(0, len(ids), step):
        chunks.append(ids[start : start + size])
        if start + size >= len(ids):  # this window reached the end
            break
    return chunks


class InjectionClassifier:
    """Wraps the Hugging Face pipeline. Create ONCE at startup, never per request."""

    def __init__(self, pipe):
        self._pipe = pipe

    @classmethod
    def load(cls, model_name: str = MODEL_NAME) -> "InjectionClassifier":
        from transformers import pipeline  # imported here: it is heavy (loads torch)

        pipe = pipeline(
            "text-classification", model=model_name, truncation=True, max_length=512
        )
        labels = set(pipe.model.config.id2label.values())
        if INJECTION_LABEL not in labels:  # fail loudly, never guess
            raise RuntimeError(f"Unexpected classifier labels: {labels}")
        return cls(pipe)

    def score(self, text: str) -> float:
        """Probability (0..1) that the text is a prompt injection.

        BLOCKING and CPU-heavy: from async code call score_async() instead.
        Long text is split into overlapping chunks; the WORST chunk wins, so an
        attack hidden at the end of a long prompt is still caught.
        """
        tokenizer = self._pipe.tokenizer
        ids = tokenizer.encode(text, add_special_tokens=False)
        if not ids:
            return 0.0
        chunks = chunk_ids(ids)
        if len(chunks) == 1:
            texts = [text]  # common case: use the original text untouched
        else:
            texts = [tokenizer.decode(c) for c in chunks]

        worst = 0.0
        for chunk_text in texts:
            result = self._pipe(chunk_text)[0]  # e.g. {'label': 'SAFE', 'score': 0.99}
            if result["label"] == INJECTION_LABEL:
                p_injection = result["score"]
            else:
                p_injection = 1.0 - result["score"]
            worst = max(worst, p_injection)
        return worst

    async def score_async(self, text: str) -> float:
        """Run score() in a worker thread so the async server does not freeze."""
        return await run_in_threadpool(self.score, text)