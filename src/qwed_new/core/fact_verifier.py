"""
Enterprise Fact Verification Engine.

Verifies factual claims against source context using deterministic methods:
1. Semantic Similarity - TF-IDF cosine similarity
2. Citation Extraction - finds supporting/refuting sentences
3. Keyword Overlap - lexical matching
4. Entity Matching - proper nouns, numbers, dates
5. Negation Detection - identifies conflicts

LLM fallback is advisory-only and never determines the final verdict.
"""

from typing import Dict, Any, List, Optional, Set, Tuple
from dataclasses import dataclass, field
import re
import math
import hashlib
import logging
import threading
from collections import Counter
from decimal import Decimal, InvalidOperation, localcontext

from qwed_new.core.failure_cause import diagnostic_for_exception
from qwed_new.providers.base import ProviderConfigError, TranslationRefused

from qwed_new.core.diagnostics import (
    AdvisoryCheck,
    DiagnosticResult,
    aggregate_batch_diagnostic,
)

from .translation_record import Translation, translation_of, with_translations
from .verification_context import VerificationContextDocument

logger = logging.getLogger(__name__)

CONSTRAINT_FACT_BATCH_VERIFIED = "fact_verifier.batch_verified"
CONSTRAINT_FACT_BATCH_UNVERIFIABLE = "fact_verifier.batch_unverifiable"
CONSTRAINT_FACT_BATCH_BLOCKED = "fact_verifier.batch_blocked"
CONSTRAINT_FACT_EMPTY_BATCH = "fact_verifier.empty_batch"


@dataclass
class Citation:
    """A citation from the source context."""
    sentence: str
    relevance_score: float
    start_index: int
    end_index: int
    support_type: str  # "supports", "refutes", "neutral"


@dataclass
class FactVerificationResult:
    """Result of fact verification."""
    verdict: str  # "SUPPORTED", "REFUTED", "NEUTRAL", "INSUFFICIENT_EVIDENCE"
    confidence: float  # 0.0 to 1.0
    reasoning: str
    citations: List[Citation] = field(default_factory=list)
    methods_used: List[str] = field(default_factory=list)
    scores: Dict[str, float] = field(default_factory=dict)


class FactVerifier:
    """
    Engine 4: Enterprise Fact Verifier.
    
    Uses deterministic methods for fact verification:
    1. Semantic similarity (TF-IDF based, no ML model needed)
    2. Keyword extraction and matching
    3. Entity extraction (numbers, dates, proper nouns)
    4. Citation extraction with sentence segmentation
    
    The LLM is only consulted as a LAST RESORT when deterministic
    methods cannot provide a confident answer.

    Attributes:
        use_llm_fallback (bool): Whether to use LLM as last resort.
    """
    
    # Stopwords for TF-IDF
    STOPWORDS = {
        'a', 'an', 'the', 'is', 'are', 'was', 'were', 'be', 'been', 'being',
        'have', 'has', 'had', 'do', 'does', 'did', 'will', 'would', 'could',
        'should', 'may', 'might', 'must', 'shall', 'can', 'need', 'dare',
        'to', 'of', 'in', 'for', 'on', 'with', 'at', 'by', 'from', 'as',
        'into', 'through', 'during', 'before', 'after', 'above', 'below',
        'between', 'under', 'again', 'further', 'then', 'once', 'here',
        'there', 'when', 'where', 'why', 'how', 'all', 'each', 'few',
        'more', 'most', 'other', 'some', 'such', 'no', 'nor', 'not',
        'only', 'own', 'same', 'so', 'than', 'too', 'very', 'just',
        'and', 'but', 'if', 'or', 'because', 'until', 'while', 'although',
        'this', 'that', 'these', 'those', 'it', 'its', 'what', 'which',
        'who', 'whom', 'whose', 'i', 'you', 'he', 'she', 'we', 'they',
        'me', 'him', 'her', 'us', 'them', 'my', 'your', 'his', 'our', 'their'
    }
    
    # Negation words that flip meaning
    NEGATION_WORDS = {
        'not', 'no', 'never', 'none', 'nothing', 'nowhere', 'neither',
        'nobody', "n't", 'cannot', "can't", "won't", "wouldn't", "shouldn't",
        "couldn't", "didn't", "doesn't", "don't", "isn't", "aren't", "wasn't",
        "weren't", "hasn't", "haven't", "hadn't"
    }
    
    # Confirmation words
    CONFIRMATION_WORDS = {
        'yes', 'correct', 'true', 'right', 'indeed', 'certainly', 'definitely',
        'absolutely', 'confirmed', 'verified', 'proven', 'accurate', 'valid'
    }

    _CURRENCY_SYMBOL_TO_CODE = {
        "$": "USD",
        "€": "EUR",
        "£": "GBP",
        "¥": "JPY",
        "₹": "INR",
    }
    _CURRENCY_WORD_TO_CODE = {
        "usd": "USD",
        "dollar": "USD",
        "dollars": "USD",
        "eur": "EUR",
        "euro": "EUR",
        "euros": "EUR",
        "gbp": "GBP",
        "pound": "GBP",
        "pounds": "GBP",
        "jpy": "JPY",
        "yen": "JPY",
        "inr": "INR",
        "rupee": "INR",
        "rupees": "INR",
        "chf": "CHF",
        "cad": "CAD",
        "aud": "AUD",
    }
    _SCALE_FACTORS = {
        "k": Decimal(1000),
        "thousand": Decimal(1000),
        "m": Decimal(1000000),
        "mn": Decimal(1000000),
        "million": Decimal(1000000),
        "b": Decimal(1000000000),
        "bn": Decimal(1000000000),
        "billion": Decimal(1000000000),
        "t": Decimal(1000000000000),
        "tn": Decimal(1000000000000),
        "trillion": Decimal(1000000000000),
    }
    _ORDINAL_UNITS = {"st", "nd", "rd", "th"}
    _UNIT_ALIASES = {
        "%": "%",
        "percent": "%",
        "pct": "%",
        "bps": "bps",
        "km": "km",
        "kilometer": "km",
        "kilometers": "km",
        "kilometre": "km",
        "kilometres": "km",
        "meter": "meter",
        "meters": "meter",
        "metre": "meter",
        "metres": "meter",
        "cm": "cm",
        "centimeter": "cm",
        "centimeters": "cm",
        "centimetre": "cm",
        "centimetres": "cm",
        "mm": "mm",
        "millimeter": "mm",
        "millimeters": "mm",
        "millimetre": "mm",
        "millimetres": "mm",
        "mi": "mile",
        "mile": "mile",
        "miles": "mile",
        "ft": "foot",
        "foot": "foot",
        "feet": "foot",
        "inch": "inch",
        "inches": "inch",
        "yd": "yard",
        "yard": "yard",
        "yards": "yard",
        "kg": "kg",
        "kilogram": "kg",
        "kilograms": "kg",
        "kilogramme": "kg",
        "kilogrammes": "kg",
        "gram": "gram",
        "grams": "gram",
        "gramme": "gram",
        "grammes": "gram",
        "mg": "mg",
        "milligram": "mg",
        "milligrams": "mg",
        "mcg": "mcg",
        "microgram": "mcg",
        "micrograms": "mcg",
        "oz": "oz",
        "ounce": "oz",
        "ounces": "oz",
        "lb": "lb",
        "lbs": "lb",
        "liter": "liter",
        "liters": "liter",
        "litre": "liter",
        "litres": "liter",
        "ml": "ml",
        "milliliter": "ml",
        "milliliters": "ml",
        "millilitre": "ml",
        "millilitres": "ml",
        "gal": "gallon",
        "gallon": "gallon",
        "gallons": "gallon",
        "sec": "second",
        "secs": "second",
        "second": "second",
        "seconds": "second",
        "min": "minute",
        "mins": "minute",
        "minute": "minute",
        "minutes": "minute",
        "hr": "hour",
        "hrs": "hour",
        "hour": "hour",
        "hours": "hour",
        "day": "day",
        "days": "day",
        "week": "week",
        "weeks": "week",
        "month": "month",
        "months": "month",
        "yr": "year",
        "yrs": "year",
        "year": "year",
        "years": "year",
        "kb": "kb",
        "mb": "mb",
        "gb": "gb",
        "tb": "tb",
        "pb": "pb",
        "kbps": "kbps",
        "mbps": "mbps",
        "gbps": "gbps",
        "hz": "hz",
        "khz": "khz",
        "mhz": "mhz",
        "ghz": "ghz",
        "ms": "ms",
    }
    _MAX_EVIDENCE_MISMATCHES = 5
    _LEFT_PUNCT = "\"'([{<\u201c\u2018"
    _RIGHT_PUNCT = "\"'.,;:!?)]}>\u201d\u2019"

    # Bounded entity extraction patterns (ReDoS-safe)
    _NUMBER_PATTERN = re.compile(
        r"(?<![A-Za-z0-9.])"
        r"(?P<sign>[-\u2212+])?"
        r"(?P<curr_pre>[$€£¥₹]\s{0,2}|\b(?:USD|EUR|GBP|JPY|INR|CHF|CAD|AUD)\s{0,2}(?=[-\u2212+]?(?:\d|\.\d)))?"
        r"(?P<sign_after>[-\u2212+])?"
        r"(?:(?P<int_part>\d{1,3}(?:,\d{3}){1,6}|\d{1,20})(?:\.(?P<frac_part>\d{1,10}))?|\.(?P<lead_frac>\d{1,10}))"
        r"(?:"
        r"\s{0,3}(?P<scale>(?:thousand|million|billion|trillion|mn|bn|tn|[kmbt])\b)"
        r"(?:\s{1,3}(?P<scale_curr>(?:dollars?|euros?|pounds?|yen|rupees?|usd|eur|gbp|jpy|inr|chf|cad|aud)\b))?"
        r"|"
        r"\s{0,3}(?P<curr_suf>(?:dollars?|euros?|pounds?|yen|rupees?|usd|eur|gbp|jpy|inr|chf|cad|aud)\b)"
        r"|"
        r"\s{0,3}(?P<unit>"
        r"%|(?:percent|pct|bps|st|nd|rd|th"
        r"|kilometers?|kilometres?|km|meters?|metres?"
        r"|centimeters?|centimetres?|cm|millimeters?|millimetres?|mm"
        r"|miles?|mi|feet|foot|ft|inches|inch|yards?|yd"
        r"|kilograms?|kilogrammes?|kg|grams?|grammes?|milligrams?|mg"
        r"|micrograms?|mcg|ounces?|oz|lbs?"
        r"|liters?|litres?|milliliters?|millilitres?|ml|gallons?|gal"
        r"|seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|years?|yrs?"
        r"|kbps|mbps|gbps|kb|mb|gb|tb|pb|ghz|mhz|khz|hz|ms)\b"
        r")"
        r")?"
        r"(?![A-Za-z0-9]|\.\d)",
        re.IGNORECASE,
    )
    _YEAR_PATTERN = re.compile(r"\b[12]\d{3}\b")
    _NAME_CANDIDATE_PATTERN = re.compile(r"[^\W\d_]{2,40}")
    _TOKEN_SCAN_PATTERN = re.compile(r"\S{1,120}")
    _SENTENCE_START_PATTERN = re.compile(r"[.!?]\s{1,50}|\n\s{0,20}")

    def __init__(self, use_llm_fallback: bool = True):
        """
        Initialize the Fact Verifier.
        
        Args:
            use_llm_fallback: Whether to use LLM as last resort (default: True).

        Example:
            >>> verifier = FactVerifier(use_llm_fallback=False)
        """
        self.use_llm_fallback = use_llm_fallback
        self._translator = None  # Lazy load
        self._translator_lock = threading.Lock()
    
    def verify_fact(
        self, 
        claim: str, 
        context: str, 
        provider: Optional[str] = None,
        min_confidence: float = 0.7
    ) -> DiagnosticResult:
        """
        Verify a factual claim against a source context.

        LLM fallback is advisory-only — it populates advisory_checks and
        never overwrites the deterministic verdict (fixes #133).

        Args:
            claim: The statement to verify.
            context: The source text.
            provider: Optional LLM provider for advisory fallback.
            min_confidence: Minimum confidence for deterministic verdict.

        Returns:
            DiagnosticResult — VERIFIED for deterministic SUPPORTED/REFUTED,
            UNVERIFIABLE for NEUTRAL/INSUFFICIENT_EVIDENCE, BLOCKED on error.

        The model's advisory names the provider and model that gave it
        (#585), and the result carries it for the audit row (#578). The
        verdict is the deterministic one, so the result's own fields name
        no model.
        """
        translations: List[Translation] = []
        return with_translations(
            self._verify_fact(claim, context, provider, min_confidence, translations),
            translations,
            provenance=False,
        )

    def _verify_fact(
        self,
        claim: str,
        context: str,
        provider: Optional[str],
        min_confidence: float,
        translations: List[Translation],
    ) -> DiagnosticResult:
        """``verify_fact``'s verdict. The model's advisory, where one is
        asked for, is added to ``translations``."""
        if not claim or not context:
            return DiagnosticResult.unverifiable(
                "Empty claim or context provided",
                {"constraint_id": "fact_verifier.empty_input"}
            )

        methods_used = []
        scores = {}
        advisory_checks = []

        try:
            # Step 1: Segment context into sentences
            sentences = self._segment_sentences(context)

            # Step 2: Find relevant sentences (citations)
            citations = self._find_relevant_sentences(claim, sentences)

            # Step 3: Semantic similarity scoring
            semantic_score = self._calculate_semantic_similarity(claim, context)
            scores["semantic_similarity"] = semantic_score
            methods_used.append({"name": "semantic_similarity", "advisory_only": False})

            # Step 4: Keyword overlap analysis
            keyword_score, keyword_details = self._analyze_keyword_overlap(claim, context)
            scores["keyword_overlap"] = keyword_score
            methods_used.append({"name": "keyword_overlap", "advisory_only": False})

            # Step 5: Entity matching (numbers, dates, names)
            entity_match, entity_details = self._match_entities(
                claim,
                context,
                citations=citations,
                sentences=sentences,
            )
            scores["entity_match"] = entity_match
            methods_used.append({"name": "entity_matching", "advisory_only": False})

            # Step 6: Negation detection
            has_negation, negation_details = self._detect_negation_conflict(claim, citations)
            scores["negation_conflict"] = 1.0 if has_negation else 0.0
            methods_used.append({"name": "negation_detection", "advisory_only": False})

            # Step 7: Calculate deterministic verdict
            verdict, confidence, reasoning = self._calculate_verdict(
                semantic_score=semantic_score,
                keyword_score=keyword_score,
                entity_match=entity_match,
                has_negation=has_negation,
                citations=citations,
                keyword_details=keyword_details,
                entity_details=entity_details,
                negation_details=negation_details
            )
        except Exception as exc:
            logger.exception("Fact verification pipeline failed")
            return DiagnosticResult.blocked(
                "Fact verification pipeline failed",
                {"constraint_id": "fact_verifier.execution_error", "error_type": type(exc).__name__},
            )

        # Step 8: LLM fallback is advisory-only (fixes #133), confidence-gated
        refusal = None
        if confidence < min_confidence and self.use_llm_fallback and provider:
            methods_used.append({"name": "llm_fallback", "advisory_only": True})
            llm_advisory, refusal = self._llm_advisory(claim, context, provider, translations)
            if llm_advisory:
                advisory_checks.append(llm_advisory)

        developer_fields: Dict[str, Any] = {
            "methods_used": methods_used,
            "deterministic_confidence": round(confidence, 3),
            "deterministic_verdict": verdict,
            "evidence": reasoning,
            "citations": [
                {
                    "sentence": c.sentence,
                    "relevance_score": round(c.relevance_score, 3),
                    "support_type": c.support_type
                }
                for c in citations[:5]
            ],
            "scores": {k: round(v, 3) for k, v in scores.items()},
        }
        if refusal is not None:
            # The request is refused rather than answered without the advisory
            # it asked for, with its cause's verdict, as on every route (#519):
            # no model configured is UNVERIFIABLE, a refused claim or context
            # BLOCKED. Its message carries nothing from a provider, and what
            # the deterministic pass computed is kept.
            return diagnostic_for_exception(refusal, developer_fields)
        if advisory_checks:
            developer_fields["advisory_checks"] = advisory_checks

        # Map deterministic verdict to DiagnosticResult.
        # NOTE (#267): Heuristic analysis (TF-IDF cosine, keyword overlap,
        # entity matching, negation detection) cannot produce VERIFIED.
        # Two different claims with similar token distributions can yield
        # the same heuristic verdict — advisory-only per QWED fail-closed contract.
        if verdict == "SUPPORTED":
            developer_fields["constraint_id"] = "fact_verifier.heuristic_supported"
            advisory_checks.append(
                AdvisoryCheck(
                    name="heuristic_supported",
                    advisory_only=True,
                    constraint_id="fact_verifier.tfidf_cosine_similarity",
                    details={
                        "deterministic_verdict": verdict,
                        # Reuse deterministic_confidence computed once upstream —
                        # never re-round in detail blocks (avoids binary float drift).
                        "confidence": str(developer_fields["deterministic_confidence"]),
                        "reasoning": reasoning,
                        "citations": developer_fields["citations"],
                        "scores": developer_fields["scores"],
                    },
                )
            )
            developer_fields["advisory_checks"] = advisory_checks
            return DiagnosticResult.unverifiable(
                "Fact claim supported by heuristic analysis — not a deterministic proof",
                developer_fields,
            )

        if verdict == "REFUTED":
            developer_fields["constraint_id"] = "fact_verifier.deterministic_refuted"
            return DiagnosticResult.blocked(
                "Fact claim refuted by deterministic analysis — negation conflict detected",
                developer_fields,
            )

        developer_fields["constraint_id"] = "fact_verifier.inconclusive"
        return DiagnosticResult.unverifiable(
            "Fact claim could not be deterministically verified",
            developer_fields,
        )
    
    # =========================================================================
    # Sentence Segmentation
    # =========================================================================
    
    def _segment_sentences(self, text: str) -> List[Tuple[str, int, int]]:
        """
        Segment text into sentences with their positions.
        
        Returns:
            List of (sentence, start_index, end_index)
        """
        if len(text) > 100000:
            text = text[:100000]  # Hard cap to prevent ReDoS on massive inputs
            
        sentences = []
        current_pos = 0

        # Standard ReDoS-safe pattern for English sentences
        # The issue was \s+ which is unbounded. \s{1,50} limits backtracking.
        safe_pattern = r'(?<=[.!?])\s{1,50}(?=[A-Z])'
        
        parts = re.split(safe_pattern, text)
        
        for part in parts:
            part = part.strip()
            if part:
                # Find the part in text efficiently
                start = text.find(part, current_pos)
                if start == -1:
                    # Fallback if strip() messed up strict finding
                     start = current_pos
                end = start + len(part)
                sentences.append((part, start, end))
                current_pos = end
        
        return sentences
    
    # =========================================================================
    # Citation Extraction
    # =========================================================================
    
    def _find_relevant_sentences(
        self, 
        claim: str, 
        sentences: List[Tuple[str, int, int]]
    ) -> List[Citation]:
        """
        Find sentences most relevant to the claim.
        """
        citations = []
        claim_tokens = self._tokenize(claim)
        claim_keywords = claim_tokens - self.STOPWORDS
        
        for sentence, start, end in sentences:
            # Calculate relevance
            sentence_tokens = self._tokenize(sentence)
            sentence_keywords = sentence_tokens - self.STOPWORDS
            
            if not sentence_keywords:
                continue
            
            # Jaccard similarity
            intersection = claim_keywords & sentence_keywords
            union = claim_keywords | sentence_keywords
            relevance = len(intersection) / len(union) if union else 0
            
            if relevance > 0.1:  # Minimum threshold
                # Determine support type based on negation
                support_type = self._determine_support_type(claim, sentence)
                
                citations.append(Citation(
                    sentence=sentence,
                    relevance_score=relevance,
                    start_index=start,
                    end_index=end,
                    support_type=support_type
                ))
        
        # Sort by relevance
        citations.sort(key=lambda x: x.relevance_score, reverse=True)
        return citations
    
    def _determine_support_type(self, claim: str, sentence: str) -> str:
        """Determine if a sentence supports, refutes, or is neutral to the claim."""
        claim_lower = claim.lower()
        sentence_lower = sentence.lower()
        
        # Check for negation in sentence that contradicts claim
        claim_has_negation = any(neg in claim_lower for neg in self.NEGATION_WORDS)
        sentence_has_negation = any(neg in sentence_lower for neg in self.NEGATION_WORDS)
        
        # If negation status differs, likely refutes
        if claim_has_negation != sentence_has_negation:
            return "refutes"
        
        # High overlap without negation conflict = supports
        claim_tokens = self._tokenize(claim) - self.STOPWORDS
        sentence_tokens = self._tokenize(sentence) - self.STOPWORDS
        overlap = len(claim_tokens & sentence_tokens) / len(claim_tokens) if claim_tokens else 0
        
        if overlap > 0.5:
            return "supports"
        elif overlap > 0.2:
            return "neutral"
        else:
            return "neutral"
    
    # =========================================================================
    # Semantic Similarity (TF-IDF based, no ML model)
    # =========================================================================
    
    def _calculate_semantic_similarity(self, claim: str, context: str) -> float:
        """
        Calculate semantic similarity using TF-IDF cosine similarity.
        No external ML models needed.
        """
        # Tokenize
        claim_tokens = self._tokenize(claim)
        context_tokens = self._tokenize(context)
        
        # Build vocabulary
        all_tokens = claim_tokens | context_tokens
        
        # Calculate TF for claim
        claim_tf = Counter(claim_tokens)
        
        # Calculate TF for context
        context_tf = Counter(context_tokens)
        
        # Calculate IDF (simplified: based on presence in claim vs context)
        # This is a simplified IDF since we only have 2 documents
        
        # Calculate TF-IDF vectors
        claim_vector = []
        context_vector = []
        
        for token in all_tokens:
            if token in self.STOPWORDS:
                continue
            
            claim_vector.append(claim_tf.get(token, 0))
            context_vector.append(context_tf.get(token, 0))
        
        # Cosine similarity
        if not claim_vector or not context_vector:
            return 0.0
        
        dot_product = sum(a * b for a, b in zip(claim_vector, context_vector))
        claim_magnitude = math.sqrt(sum(a * a for a in claim_vector))
        context_magnitude = math.sqrt(sum(b * b for b in context_vector))
        
        if claim_magnitude == 0 or context_magnitude == 0:
            return 0.0
        
        return dot_product / (claim_magnitude * context_magnitude)
    
    # =========================================================================
    # Keyword Analysis
    # =========================================================================
    
    def _analyze_keyword_overlap(self, claim: str, context: str) -> Tuple[float, Dict]:
        """
        Analyze keyword overlap between claim and context.
        """
        claim_tokens = self._tokenize(claim) - self.STOPWORDS
        context_tokens = self._tokenize(context) - self.STOPWORDS
        
        if not claim_tokens:
            return 0.0, {"matched": [], "missing": []}
        
        matched = claim_tokens & context_tokens
        missing = claim_tokens - context_tokens
        
        score = len(matched) / len(claim_tokens)
        
        return score, {
            "matched": sorted(matched),
            "missing": sorted(missing),
            "total_claim_keywords": len(claim_tokens)
        }
    
    # =========================================================================
    # Entity Matching
    # =========================================================================

    @staticmethod
    def _normalize_decimal_str(
        raw_num: str,
        scale: Optional[Decimal] = None,
        negative: bool = False,
    ) -> str:
        """Normalize numeric strings using Decimal without scientific notation."""
        cleaned = raw_num.replace(",", "")
        try:
            with localcontext() as ctx:
                ctx.prec = 64
                dec = Decimal(cleaned)
                if scale is not None:
                    dec *= scale
                if negative:
                    dec = -dec
                if dec == 0:
                    return "0"
                if dec == dec.to_integral_value():
                    return str(dec.to_integral_value())
                return format(dec, "f").rstrip("0").rstrip(".")
        except InvalidOperation:
            return f"-{cleaned}" if negative and not cleaned.startswith("-") else cleaned

    def _extract_numeric_and_year_entities_with_spans(
        self, text: str
    ) -> Tuple[List[Tuple[str, str, str, str]], List[str], List[Tuple[int, int]]]:
        """Extract normalized numeric entities, 4-digit years, and consumed character spans."""
        years: Dict[str, None] = {}
        numbers: Dict[Tuple[str, str, str], str] = {}
        parsed_spans: List[Tuple[int, int]] = []

        for match in self._NUMBER_PATTERN.finditer(text):
            span_start, span_end = match.span()
            sign_raw = match.group("sign") or match.group("sign_after") or ""
            curr_pre_raw = (match.group("curr_pre") or "").strip().lower()
            curr_suf_raw = (
                match.group("scale_curr") or match.group("curr_suf") or ""
            ).strip().lower()
            int_part = match.group("int_part")
            frac_part = match.group("frac_part")
            lead_frac = match.group("lead_frac")
            scale_raw = (match.group("scale") or "").lower()
            unit_raw = (match.group("unit") or "").lower()
            display = match.group(0).strip()

            currency = (
                self._CURRENCY_SYMBOL_TO_CODE.get(curr_pre_raw)
                or self._CURRENCY_WORD_TO_CODE.get(curr_pre_raw)
                or self._CURRENCY_WORD_TO_CODE.get(curr_suf_raw)
                or ""
            )

            is_negative = sign_raw in {"-", "\u2212"}
            # Accounting parentheses around a currency amount, e.g. ($5 million), denote negative.
            if (
                not sign_raw
                and curr_pre_raw
                and span_start > 0
                and span_end < len(text)
                and text[span_start - 1] == "("
                and text[span_end] == ")"
            ):
                is_negative = True
                span_start -= 1
                span_end += 1
                display = text[span_start:span_end]

            parsed_spans.append((span_start, span_end))

            if (
                not is_negative
                and not sign_raw
                and not currency
                and int_part is not None
                and frac_part is None
                and not scale_raw
                and not unit_raw
                and self._YEAR_PATTERN.fullmatch(int_part)
            ):
                years.setdefault(int_part, None)
                continue

            if int_part is not None:
                num_str = int_part.replace(",", "") + (
                    f".{frac_part}" if frac_part is not None else ""
                )
            else:
                num_str = f"0.{lead_frac}"

            scale_factor = self._SCALE_FACTORS.get(scale_raw) if scale_raw else None
            norm_num = self._normalize_decimal_str(
                num_str, scale=scale_factor, negative=is_negative
            )

            if unit_raw in self._ORDINAL_UNITS:
                norm_unit = ""
            else:
                norm_unit = self._UNIT_ALIASES.get(unit_raw, unit_raw)

            key = (norm_num, norm_unit, currency)
            numbers.setdefault(key, display)

        number_entries = [
            (norm_num, norm_unit, currency, display)
            for (norm_num, norm_unit, currency), display in numbers.items()
        ]
        return number_entries, list(years.keys()), parsed_spans

    def _extract_numeric_and_year_entities(
        self, text: str
    ) -> Tuple[List[Tuple[str, str, str, str]], List[str]]:
        """Extract normalized numeric/amount/rate entities and 4-digit years without double-counting."""
        number_entries, years, _ = self._extract_numeric_and_year_entities_with_spans(text)
        return number_entries, years

    def _extract_raw_and_unparsed_digit_tokens(
        self, text: str, parsed_spans: List[Tuple[int, int]]
    ) -> Tuple[Set[str], List[str]]:
        """
        Return (all_stripped_tokens_lower, unparsed_digit_tokens) in O(N) using a
        two-pointer pass over sorted parsed_spans.
        """
        all_tokens_lower: Set[str] = set()
        unparsed_digit_tokens: Dict[str, None] = {}
        span_idx = 0
        num_spans = len(parsed_spans)

        for tok_match in self._TOKEN_SCAN_PATTERN.finditer(text):
            t_start, t_end = tok_match.span()
            raw_tok = tok_match.group(0)

            left_trimmed = raw_tok.lstrip(self._LEFT_PUNCT)
            l_delta = len(raw_tok) - len(left_trimmed)
            stripped = left_trimmed.rstrip(self._RIGHT_PUNCT)
            r_delta = len(left_trimmed) - len(stripped)
            if not stripped:
                continue
            s_start = t_start + l_delta
            s_end = t_end - r_delta

            all_tokens_lower.add(stripped.lower())

            if not any(ch.isdigit() for ch in stripped):
                continue

            while span_idx < num_spans and parsed_spans[span_idx][1] <= s_start:
                span_idx += 1

            pos = s_start
            idx = span_idx
            while pos < s_end:
                while idx < num_spans and parsed_spans[idx][1] <= pos:
                    idx += 1
                if idx < num_spans and parsed_spans[idx][0] <= pos < parsed_spans[idx][1]:
                    pos = parsed_spans[idx][1]
                elif pos > s_start and text[pos] in {"-", "\u2013"}:
                    next_pos = pos + 1
                    while idx < num_spans and parsed_spans[idx][1] <= next_pos:
                        idx += 1
                    if idx < num_spans and parsed_spans[idx][0] <= next_pos < parsed_spans[idx][1]:
                        pos = next_pos
                    else:
                        break
                else:
                    break

            if pos < s_end:
                unparsed_digit_tokens.setdefault(stripped, None)

        return all_tokens_lower, list(unparsed_digit_tokens.keys())

    @staticmethod
    def _numbers_match(
        claim_entry: Tuple[str, str, str, str],
        context_entry: Tuple[str, str, str, str],
    ) -> bool:
        """Check whether two normalized numeric entities represent the same value."""
        c_num, c_unit, c_curr, _ = claim_entry
        ctx_num, ctx_unit, ctx_curr, _ = context_entry
        if c_num != ctx_num or c_unit != ctx_unit:
            return False
        # Fail closed on currency: both sides must agree (including both empty).
        # If only one side specifies a currency (e.g. "€100" vs "100 pesos" or "$100" vs "100"),
        # do not treat the missing currency as a wildcard.
        return c_curr == ctx_curr

    @staticmethod
    def _build_number_index(
        entries: List[Tuple[str, str, str, str]],
    ) -> Dict[Tuple[str, str], Dict[str, Tuple[str, str, str, str]]]:
        """Index numeric entries by (normalized_value, normalized_unit) -> {currency: entry}."""
        index: Dict[Tuple[str, str], Dict[str, Tuple[str, str, str, str]]] = {}
        for entry in entries:
            norm_num, norm_unit, currency, _ = entry
            index.setdefault((norm_num, norm_unit), {}).setdefault(currency, entry)
        return index

    @staticmethod
    def _build_kind_index(
        entries: List[Tuple[str, str, str, str]],
    ) -> Dict[Tuple[str, bool], List[str]]:
        """Index numeric displays by kind (normalized_unit, has_currency)."""
        kinds: Dict[Tuple[str, bool], List[str]] = {}
        for _, norm_unit, currency, display in entries:
            kinds.setdefault((norm_unit, bool(currency)), []).append(display)
        return kinds

    def _entry_in_number_index(
        self,
        entry: Tuple[str, str, str, str],
        number_index: Dict[Tuple[str, str], Dict[str, Tuple[str, str, str, str]]],
    ) -> bool:
        """O(1) lookup checking whether an entry matches any entry in number_index."""
        bucket = number_index.get((entry[0], entry[1]))
        if not bucket:
            return False
        ctx_entry = bucket.get(entry[2])
        if ctx_entry is None:
            return False
        return self._numbers_match(entry, ctx_entry)

    def _extract_name_entities(
        self,
        text: str,
        excluded_spans: Optional[List[Tuple[int, int]]] = None,
    ) -> Tuple[List[str], List[str]]:
        """Extract (mid_sentence_names, sentence_initial_names), preserving order and excluding stopwords."""
        sentence_starts = {0}
        leading_ws = re.match(r"\s{1,50}", text)
        if leading_ws:
            sentence_starts.add(leading_ws.end())
        for match in self._SENTENCE_START_PATTERN.finditer(text):
            sentence_starts.add(match.end())

        spans = excluded_spans or []
        span_idx = 0
        num_spans = len(spans)

        mid_names: Dict[str, None] = {}
        init_names: Dict[str, None] = {}
        for match in self._NAME_CANDIDATE_PATTERN.finditer(text):
            m_start, m_end = match.span()
            if (m_start > 0 and text[m_start - 1].isdigit()) or (
                m_end < len(text) and text[m_end].isdigit()
            ):
                continue
            while span_idx < num_spans and spans[span_idx][1] <= m_start:
                span_idx += 1
            if span_idx < num_spans and spans[span_idx][0] < m_end and m_start < spans[span_idx][1]:
                continue

            word = match.group(0)
            if not word[0].isupper():
                continue
            is_mixed_or_title = any(ch.islower() for ch in word[1:])
            is_acronym = word.isupper() and 2 <= len(word) <= 10
            if not (is_mixed_or_title or is_acronym):
                continue
            if word.lower() in self.STOPWORDS:
                continue
            if m_start in sentence_starts:
                init_names.setdefault(word, None)
            else:
                mid_names.setdefault(word, None)

        init_only = [word for word in init_names if word not in mid_names]
        return list(mid_names.keys()), init_only

    def _match_entities(
        self,
        claim: str,
        context: str,
        citations: Optional[List[Citation]] = None,
        sentences: Optional[List[Tuple[str, int, int]]] = None,
    ) -> Tuple[float, Dict]:
        """
        Extract and match entities (numbers/amounts, years, names) without
        double-counting 4-digit years, and record entity mismatches.

        Known limitations of deterministic heuristic entity matching (see #720):
        - Names written all in lower case or all in capitals (for multi-word phrases
          such as "the eiffel tower is in london") are not extracted as proper nouns.
        - Two figures swapped inside one sentence (e.g. "Alpha earned $5M and Beta
          earned $9M" vs "Alpha earned $9M and Beta earned $5M") still share the
          same entity set.
        - Numbers written purely in words (e.g. "five million") are not parsed as
          numeric entities.
        """
        claim_num_entries, claim_years, claim_spans = (
            self._extract_numeric_and_year_entities_with_spans(claim)
        )
        context_num_entries, context_years, context_spans = (
            self._extract_numeric_and_year_entities_with_spans(context)
        )
        _, claim_unparsed_digits = self._extract_raw_and_unparsed_digit_tokens(
            claim, claim_spans
        )
        context_raw_tokens_lower, context_unparsed_digits = (
            self._extract_raw_and_unparsed_digit_tokens(context, context_spans)
        )

        context_num_index = self._build_number_index(context_num_entries)
        claim_num_index = self._build_number_index(claim_num_entries)
        context_year_set = set(context_years)
        claim_year_set = set(claim_years)

        top_citation = citations[0] if citations else None
        if top_citation is not None:
            top_num_entries, top_years, _ = (
                self._extract_numeric_and_year_entities_with_spans(top_citation.sentence)
            )
            top_num_index = self._build_number_index(top_num_entries)
            top_kind_index = self._build_kind_index(top_num_entries)
            top_year_set = set(top_years)
        else:
            top_num_index = {}
            top_kind_index = {}
            top_year_set = set()

        # Match numbers / amounts / percentages in O(N + M)
        matched_number_displays: List[str] = []
        unmatched_number_displays: List[str] = []
        number_specific_conflicts: Dict[str, List[str]] = {}
        for c_entry in claim_num_entries:
            c_num, c_unit, c_curr, c_display = c_entry
            is_bare = c_unit == "" and not c_curr

            if top_citation is not None:
                in_top = self._entry_in_number_index(c_entry, top_num_index) or (
                    is_bare and c_num in top_year_set
                )
                if in_top:
                    matched_number_displays.append(c_display)
                    continue
                same_kind_in_top = top_kind_index.get((c_unit, bool(c_curr)))
                if same_kind_in_top:
                    unmatched_number_displays.append(c_display)
                    number_specific_conflicts[c_display] = same_kind_in_top[:3]
                    continue

            in_ctx = self._entry_in_number_index(c_entry, context_num_index) or (
                is_bare and c_num in context_year_set
            )
            if in_ctx:
                matched_number_displays.append(c_display)
            else:
                unmatched_number_displays.append(c_display)

        # Unparsed digit tokens (e.g. "1.2.3", "1920s", "5foo") must appear verbatim in context
        unparsed_matched_displays: List[str] = []
        unparsed_unmatched_displays: List[str] = []
        for tok in claim_unparsed_digits:
            if tok.lower() in context_raw_tokens_lower:
                unparsed_matched_displays.append(tok)
            else:
                unparsed_unmatched_displays.append(tok)

        # Match years (counted once, never duplicated in numbers)
        matched_years: List[str] = []
        unmatched_years: List[str] = []
        year_specific_conflicts: Dict[str, List[str]] = {}
        for year in claim_years:
            if top_citation is not None:
                in_top_year = year in top_year_set or self._entry_in_number_index(
                    (year, "", "", year), top_num_index
                )
                if in_top_year:
                    matched_years.append(year)
                    continue
                if top_years:
                    unmatched_years.append(year)
                    year_specific_conflicts[year] = top_years[:3]
                    continue

            in_ctx_year = year in context_year_set or self._entry_in_number_index(
                (year, "", "", year), context_num_index
            )
            if in_ctx_year:
                matched_years.append(year)
            else:
                unmatched_years.append(year)

        # Match proper nouns / capitalized named entities
        claim_mid_names, claim_init_names = self._extract_name_entities(
            claim, excluded_spans=claim_spans
        )
        context_mid_names, context_init_names = self._extract_name_entities(
            context, excluded_spans=context_spans
        )
        context_all_names = list(dict.fromkeys(context_mid_names + context_init_names))
        context_all_name_set = set(context_all_names)
        claim_tokens = self._tokenize(claim)

        claim_all_name_set = set(claim_mid_names) | set(claim_init_names)
        unmatched_context_names = [
            name
            for name in context_all_names
            if name not in claim_all_name_set and name.lower() not in claim_tokens
        ]

        # Track sentence-initial claim words only when absent/present evidence is clear:
        # match if present in context names, or if a context sentence starts with an
        # unmatched name and contains the rest of the claim sentence's keywords.
        claim_sentences = self._segment_sentences(claim)
        ctx_sentences = sentences if sentences is not None else self._segment_sentences(context)
        ctx_sent_records: List[Tuple[str, Set[str]]] = []
        for ctx_sent, _, _ in ctx_sentences:
            _, _, ctx_sent_spans = self._extract_numeric_and_year_entities_with_spans(ctx_sent)
            _, ctx_sent_inits = self._extract_name_entities(
                ctx_sent, excluded_spans=ctx_sent_spans
            )
            first_match = self._NAME_CANDIDATE_PATTERN.match(ctx_sent.lstrip())
            first_word = first_match.group(0) if first_match else ""
            if (
                first_word
                and first_word in ctx_sent_inits
                and first_word not in claim_all_name_set
                and first_word.lower() not in claim_tokens
            ):
                ctx_sent_records.append((first_word, self._tokenize(ctx_sent)))

        tracked_claim_names: List[str] = list(claim_mid_names)
        for name in claim_init_names:
            if name in context_all_name_set:
                tracked_claim_names.append(name)
            elif ctx_sent_records:
                claim_sent_other_kw: Optional[Set[str]] = None
                for c_sent, _, _ in claim_sentences:
                    c_first = self._NAME_CANDIDATE_PATTERN.match(c_sent.lstrip())
                    if c_first and c_first.group(0) == name:
                        claim_sent_other_kw = (
                            self._tokenize(c_sent) - self.STOPWORDS
                        ) - {name.lower()}
                        break
                if claim_sent_other_kw is None:
                    claim_sent_other_kw = (claim_tokens - self.STOPWORDS) - {name.lower()}
                if claim_sent_other_kw and any(
                    claim_sent_other_kw.issubset(ctx_sent_tokens)
                    for _, ctx_sent_tokens in ctx_sent_records
                ):
                    tracked_claim_names.append(name)

        matched_names = [
            name for name in tracked_claim_names if name in context_all_name_set
        ]
        unmatched_names = [
            name for name in tracked_claim_names if name not in context_all_name_set
        ]

        # Gather same-kind conflicting values, preferring top cited sentences
        cited_text = " ".join(c.sentence for c in (citations or [])[:3])
        if cited_text:
            cited_num_entries, cited_years, cited_spans = (
                self._extract_numeric_and_year_entities_with_spans(cited_text)
            )
            _, cited_unparsed_digits = self._extract_raw_and_unparsed_digit_tokens(
                cited_text, cited_spans
            )
            cited_mid_names, cited_init_names = self._extract_name_entities(
                cited_text, excluded_spans=cited_spans
            )
            cited_all_names = list(dict.fromkeys(cited_mid_names + cited_init_names))
        else:
            cited_num_entries, cited_years, cited_unparsed_digits, cited_all_names = (
                [],
                [],
                [],
                [],
            )

        def _unmatched_ctx_numbers(
            entries: List[Tuple[str, str, str, str]], limit: int = 3
        ) -> List[str]:
            out: List[str] = []
            for entry in entries:
                is_bare = entry[1] == "" and not entry[2]
                matched = self._entry_in_number_index(entry, claim_num_index) or (
                    is_bare and entry[0] in claim_year_set
                )
                if not matched:
                    out.append(entry[3])
                    if len(out) >= limit:
                        break
            return out

        claim_raw_tokens_lower = {tok.lower() for tok in claim_unparsed_digits}
        conflicting_unparsed = [
            tok for tok in cited_unparsed_digits if tok.lower() not in claim_raw_tokens_lower
        ][:3] or [
            tok for tok in context_unparsed_digits if tok.lower() not in claim_raw_tokens_lower
        ][:3]

        conflicting_numbers = _unmatched_ctx_numbers(cited_num_entries) or _unmatched_ctx_numbers(
            context_num_entries
        )
        conflicting_years = [
            year for year in cited_years if year not in claim_year_set
        ][:3] or [year for year in context_years if year not in claim_year_set][:3]
        if not conflicting_years:
            conflicting_years = [
                entry[3]
                for entry in context_num_entries
                if entry[1] == ""
                and not entry[2]
                and self._YEAR_PATTERN.fullmatch(entry[0])
                and entry[0] not in claim_year_set
            ][:3]
        conflicting_names = [
            name
            for name in cited_all_names
            if name not in claim_all_name_set and name.lower() not in claim_tokens
        ][:3] or unmatched_context_names[:3]

        mismatches: List[Dict[str, Any]] = []
        for year in unmatched_years:
            mismatches.append(
                {
                    "type": "year",
                    "claim_value": year,
                    "context_values": year_specific_conflicts.get(year, conflicting_years),
                }
            )
        for num_display in unmatched_number_displays:
            mismatches.append(
                {
                    "type": "number",
                    "claim_value": num_display,
                    "context_values": number_specific_conflicts.get(
                        num_display, conflicting_numbers
                    ),
                }
            )
        for tok in unparsed_unmatched_displays:
            mismatches.append(
                {
                    "type": "number",
                    "claim_value": tok,
                    "context_values": conflicting_unparsed or conflicting_numbers,
                }
            )
        for name in unmatched_names:
            mismatches.append(
                {
                    "type": "name",
                    "claim_value": name,
                    "context_values": conflicting_names,
                }
            )

        # Calculate score
        all_claim_number_displays = [entry[3] for entry in claim_num_entries] + claim_unparsed_digits
        all_matched_number_displays = matched_number_displays + unparsed_matched_displays
        all_unmatched_number_displays = unmatched_number_displays + unparsed_unmatched_displays

        total_entities = (
            len(all_claim_number_displays) + len(claim_years) + len(tracked_claim_names)
        )
        matched_entities = (
            len(all_matched_number_displays) + len(matched_years) + len(matched_names)
        )

        # No entities to match = neutral (1.0)
        score = 1.0 if total_entities == 0 else matched_entities / total_entities

        return score, {
            "numbers": {
                "in_claim": all_claim_number_displays,
                "matched": all_matched_number_displays,
                "unmatched": all_unmatched_number_displays,
            },
            "years": {
                "in_claim": claim_years,
                "matched": matched_years,
                "unmatched": unmatched_years,
            },
            "names": {
                "in_claim": tracked_claim_names,
                "matched": matched_names,
                "unmatched": unmatched_names,
            },
            "mismatches": mismatches,
        }
    
    # =========================================================================
    # Negation Detection
    # =========================================================================
    
    def _detect_negation_conflict(
        self, 
        claim: str, 
        citations: List[Citation]
    ) -> Tuple[bool, Dict]:
        """
        Detect if there's a negation conflict between claim and citations.
        """
        claim_has_negation = any(
            neg in claim.lower() 
            for neg in self.NEGATION_WORDS
        )
        
        conflicts = []
        
        for citation in citations[:3]:  # Check top 3 citations
            sentence_has_negation = any(
                neg in citation.sentence.lower() 
                for neg in self.NEGATION_WORDS
            )
            
            if claim_has_negation != sentence_has_negation:
                conflicts.append({
                    "sentence": citation.sentence[:100],
                    "claim_negated": claim_has_negation,
                    "sentence_negated": sentence_has_negation
                })
        
        return len(conflicts) > 0, {"conflicts": conflicts}
    
    # =========================================================================
    # Verdict Calculation
    # =========================================================================
    
    def _calculate_verdict(
        self,
        semantic_score: float,
        keyword_score: float,
        entity_match: float,
        has_negation: bool,
        citations: List[Citation],
        keyword_details: Dict,
        entity_details: Dict,
        negation_details: Dict
    ) -> Tuple[str, float, str]:
        """
        Calculate final verdict based on all scores.
        """
        # Aggregate score (weighted)
        aggregate = (
            semantic_score * 0.3 +
            keyword_score * 0.3 +
            entity_match * 0.2 +
            (0.0 if has_negation else 0.2)
        )
        
        # Check citation support types
        support_citations = [c for c in citations if c.support_type == "supports"]
        refute_citations = [c for c in citations if c.support_type == "refutes"]
        mismatches = entity_details.get("mismatches", [])
        has_entity_mismatch = bool(mismatches)
        
        # Build reasoning
        reasoning_parts = []
        
        if keyword_details.get("matched"):
            reasoning_parts.append(f"Keywords matched: {', '.join(keyword_details['matched'][:5])}")
        if keyword_details.get("missing"):
            reasoning_parts.append(f"Keywords not found: {', '.join(keyword_details['missing'][:3])}")
        
        entity_info = entity_details.get("numbers", {})
        if entity_info.get("matched"):
            matched_nums = entity_info["matched"]
            shown_nums = ", ".join(matched_nums[:10])
            if len(matched_nums) > 10:
                shown_nums += f" (+{len(matched_nums) - 10} more)"
            reasoning_parts.append(f"Numbers matched: {shown_nums}")

        year_info = entity_details.get("years", {})
        if year_info.get("matched"):
            reasoning_parts.append(f"Years matched: {', '.join(year_info['matched'][:10])}")

        for mismatch in mismatches[: self._MAX_EVIDENCE_MISMATCHES]:
            ctx_vals = mismatch.get("context_values") or []
            if ctx_vals:
                reasoning_parts.append(
                    f"Entity mismatch ({mismatch['type']}): claim '{mismatch['claim_value']}' "
                    f"conflicts with context '{', '.join(ctx_vals)}'"
                )
            else:
                reasoning_parts.append(
                    f"Entity mismatch ({mismatch['type']}): claim '{mismatch['claim_value']}' "
                    "not found in context"
                )
        if len(mismatches) > self._MAX_EVIDENCE_MISMATCHES:
            reasoning_parts.append(
                f"Plus {len(mismatches) - self._MAX_EVIDENCE_MISMATCHES} additional entity mismatch(es)"
            )
        
        if has_negation:
            reasoning_parts.append("Warning: Negation conflict detected")
        
        reasoning = ". ".join(reasoning_parts) if reasoning_parts else "Analysis complete."
        
        # Determine verdict
        if has_negation and len(refute_citations) > len(support_citations):
            verdict = "REFUTED"
            confidence = min(0.9, aggregate + 0.2)
        elif has_entity_mismatch:
            # A differing or unsupported year, amount/number, or named entity
            # must never be reported as heuristically SUPPORTED (#720).
            verdict = "NEUTRAL" if aggregate >= 0.4 else "INSUFFICIENT_EVIDENCE"
            confidence = min(aggregate, 0.65)
        elif aggregate >= 0.7 and len(support_citations) >= len(refute_citations):
            verdict = "SUPPORTED"
            confidence = aggregate
        elif aggregate >= 0.4:
            verdict = "NEUTRAL"
            confidence = aggregate
        elif aggregate >= 0.2:
            verdict = "INSUFFICIENT_EVIDENCE"
            confidence = aggregate
        else:
            verdict = "INSUFFICIENT_EVIDENCE"
            confidence = aggregate
        
        return verdict, confidence, reasoning
    
    # =========================================================================
    # LLM Fallback (Last Resort)
    # =========================================================================
    
    def _llm_fallback(
        self, 
        claim: str, 
        context: str, 
        provider: str
    ) -> Optional[Dict]:
        """
        Use LLM as last resort when deterministic methods are insufficient.

        A provider failure gives no advisory (None). ProviderConfigError and
        TranslationRefused are raised: the provider cannot run as selected, or
        the claim or context was refused (#632), which the caller must see.
        """
        try:
            translator = self._translator
            if translator is None:
                with self._translator_lock:
                    if self._translator is None:
                        from qwed_new.core.translator import TranslationLayer
                        self._translator = TranslationLayer()
                    translator = self._translator
            
            return translator.verify_fact(claim, context, provider=provider)
        except (ProviderConfigError, TranslationRefused):
            raise
        except Exception:
            return None

    def _llm_advisory(
        self, claim: str, context: str, provider: str, translations: List[Translation]
    ) -> Tuple[Optional[AdvisoryCheck], Optional[ValueError]]:
        """The model advisory, or why the request is refused instead.

        Returns ``(advisory, None)``, the advisory None when the provider
        failed; or ``(None, refused)`` when the request is refused rather
        than answered without the advisory it asked for (#519 names the
        cause from the exception). An
        advisory names the provider and model that gave it (#585), and is
        added to ``translations`` (#578).
        """
        try:
            llm_result = self._llm_fallback(claim, context, provider)
        except ProviderConfigError as e:
            # The provider the request names cannot run (an unknown name,
            # or no model): the setting to fix, not a provider failure.
            logger.warning("Fact advisory stopped: %s", e)
            return None, e
        except TranslationRefused as e:
            # The claim or context was refused before the model saw it (#632).
            logger.warning("Fact advisory refused: %s", e)
            return None, e
        if llm_result is None:
            return None, None
        # Read on this thread, right after the call (#585). An empty answer
        # is kept too: it is what the model returned (#578).
        translation = translation_of(self._translator, "fact", llm_result, provider)
        translations.append(translation)
        if not llm_result:
            return None, None
        provenance = translation.provenance()
        return AdvisoryCheck(
            name="llm_fallback",
            constraint_id="fact_verifier.llm_advisory_only",
            details={
                "llm_verdict": llm_result.get("verdict"),
                "llm_confidence": llm_result.get("confidence"),
                "llm_reasoning": llm_result.get("reasoning"),
                "advisory_only": True,
                **provenance,
            }
        ), None

    # =========================================================================
    # Utilities
    # =========================================================================
    
    def _tokenize(self, text: str) -> set:
        """Tokenize text into lowercase words."""
        return set(re.findall(r'\b[^\W\d_]+\b', text.lower()))

    def to_verification_context(self, result: "DiagnosticResult", query: str, attestation_token: Optional[str] = None) -> "VerificationContextDocument":
        """Map a DiagnosticResult to a Verification Context v1.0 document."""
        from .verification_context_bridge import verification_context_from_diagnostic_result
        return verification_context_from_diagnostic_result(
            result,
            formal_statement=query,
            attestation_token=attestation_token,
            verifier="FactVerifier",
        )



# =============================================================================
# Batch Verification
# =============================================================================


class BatchFactVerifier:
    """
    Batch verification for multiple claims against a single context.

    Attributes:
        verifier (FactVerifier): The underlying verifier instance.
    """
    
    def __init__(self):
        """Initialize BatchFactVerifier."""
        self.verifier = FactVerifier()
    
    def verify_batch(
        self, 
        claims: List[str], 
        context: str,
        provider: Optional[str] = None
    ) -> DiagnosticResult:
        """
        Verify multiple claims against the same context.

        Returns a single :class:`DiagnosticResult`. Per-claim verdicts live in
        ``developer_fields.results`` (each a serialized per-claim
        DiagnosticResult) and ``developer_fields.summary``.

        The batch is authoritative (VERIFIED with ``proof_ref``) only when every
        claim is deterministically verified. A batch containing any refuted,
        blocked, or inconclusive claim returns BLOCKED/UNVERIFIABLE (non-
        authoritative, ``proof_ref`` None) so generic consumers that admit on
        ``is_authoritative`` can never accept a partially-proven batch.

        Args:
            claims: List of claims to verify.
            context: The source context text.
            provider: Optional LLM provider.

        Example:
            >>> batch = verifier.verify_batch(["Claim 1", "Claim 2"], "context")
            >>> print(batch.developer_fields["summary"]["verified"])
        """
        items: List[Dict[str, Any]] = []
        for claim in claims:
            result = self.verifier.verify_fact(claim, context, provider)
            serialized = result.to_dict()
            serialized["claim"] = claim
            items.append(serialized)

        # Bind the shared source context into the batch proof so the verdict can
        # be re-derived from the evidence (same claims against a different context
        # must not share a proof).
        extra_evidence: Dict[str, Any] = {}
        if isinstance(context, str):
            extra_evidence["context_sha256"] = hashlib.sha256(
                context.encode("utf-8")
            ).hexdigest()

        # NOTE: the VERIFIED branch of the shared aggregator is future-facing for
        # this engine — ``verify_fact`` maps heuristic SUPPORTED to UNVERIFIABLE
        # (#267), so a fact batch is currently never authoritative. The branch is
        # retained (mirroring ``stats_verifier.CONSTRAINT_STATS_VALID``) so a
        # future deterministic fact-proof path can produce an authoritative batch
        # without weakening the fail-closed contract.
        return aggregate_batch_diagnostic(
            items,
            claims,
            engine="FactVerifier",
            constraints={
                "verified": CONSTRAINT_FACT_BATCH_VERIFIED,
                "blocked": CONSTRAINT_FACT_BATCH_BLOCKED,
                "unverifiable": CONSTRAINT_FACT_BATCH_UNVERIFIABLE,
                "empty": CONSTRAINT_FACT_EMPTY_BATCH,
            },
            messages={
                "empty": "Batch fact verification failed: no claims were provided.",
                "blocked": (
                    "Batch fact verification flagged refuted or failed claims; "
                    "the batch is not admissible."
                ),
                "unverifiable": (
                    "Batch fact verification is inconclusive: some claims could "
                    "not be deterministically verified."
                ),
                "verified": "Batch fact verification succeeded: all claims were verified.",
            },
            extra_evidence=extra_evidence,
        )

    def to_verification_context(self, result: "DiagnosticResult", query: str, attestation_token: Optional[str] = None) -> "VerificationContextDocument":
        """Map a DiagnosticResult to a Verification Context v1.0 document."""
        from .verification_context_bridge import verification_context_from_diagnostic_result
        return verification_context_from_diagnostic_result(
            result,
            formal_statement=query,
            attestation_token=attestation_token,
            verifier="BatchFactVerifier",
        )


