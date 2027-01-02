"""Offline unit tests for FactVerifier entity matching and contradiction detection (#720)."""

import pytest

from qwed_new.core.diagnostics import DiagnosticStatus
from qwed_new.core.fact_verifier import BatchFactVerifier, FactVerifier


EIFFEL_CONTEXT = "The Eiffel Tower is in Paris. It was completed in 1889."


@pytest.fixture
def verifier() -> FactVerifier:
    return FactVerifier(use_llm_fallback=False)


class TestIssue720Scenarios:
    """Tests covering all six scenarios from QWED-AI/qwed-verification#720."""

    def test_valid_supported_claim(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The Eiffel Tower was completed in 1889.",
            EIFFEL_CONTEXT,
        )
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.is_verified is False
        assert result.proof_ref is None
        assert result.developer_fields["deterministic_verdict"] == "SUPPORTED"
        assert result.developer_fields["constraint_id"] == "fact_verifier.heuristic_supported"
        assert result.developer_fields["scores"]["entity_match"] == pytest.approx(1.0)

    def test_mismatched_year_is_neutral_never_supported(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The Eiffel Tower was completed in 1925.",
            EIFFEL_CONTEXT,
        )
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.is_verified is False
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        assert result.developer_fields["constraint_id"] == "fact_verifier.inconclusive"
        assert result.developer_fields["deterministic_confidence"] < 0.7
        evidence = result.developer_fields["evidence"]
        assert "1925" in evidence
        assert "1889" in evidence

    def test_mismatched_place_is_neutral_never_supported(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The Eiffel Tower is in London.",
            EIFFEL_CONTEXT,
        )
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.is_verified is False
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        assert result.developer_fields["constraint_id"] == "fact_verifier.inconclusive"
        assert result.developer_fields["deterministic_confidence"] < 0.7
        evidence = result.developer_fields["evidence"]
        assert "London" in evidence
        assert "Paris" in evidence

    def test_negated_claim_still_refuted(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The Eiffel Tower was not completed in 1889.",
            EIFFEL_CONTEXT,
        )
        assert result.status == DiagnosticStatus.BLOCKED
        assert result.is_verified is False
        assert result.developer_fields["deterministic_verdict"] == "REFUTED"
        assert result.developer_fields["constraint_id"] == "fact_verifier.deterministic_refuted"

    def test_mismatched_revenue_amount_is_neutral(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "Revenue was 9.8 million dollars in 2025.",
            "Revenue was 4.2 million dollars in 2025.",
        )
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        assert result.developer_fields["deterministic_confidence"] < 0.7
        evidence = result.developer_fields["evidence"]
        assert "9.8 million" in evidence
        assert "4.2 million" in evidence

    def test_mismatched_loan_rate_is_neutral(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The loan rate is 15 percent.",
            "The loan rate is 5 percent.",
        )
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        assert result.developer_fields["deterministic_confidence"] < 0.7
        evidence = result.developer_fields["evidence"]
        assert "15 percent" in evidence
        assert "5 percent" in evidence


class TestYearDeduplication:
    """Four-digit years must be counted once in years, never duplicated in numbers."""

    def test_year_not_double_counted_on_match(self, verifier: FactVerifier):
        score, details = verifier._match_entities(
            "The Eiffel Tower was completed in 1889.",
            EIFFEL_CONTEXT,
        )
        assert details["years"]["in_claim"] == ["1889"]
        assert details["years"]["matched"] == ["1889"]
        assert details["numbers"]["in_claim"] == []
        assert score == pytest.approx(1.0)

    def test_year_not_double_counted_on_mismatch(self, verifier: FactVerifier):
        score, details = verifier._match_entities(
            "The Eiffel Tower was completed in 1925.",
            EIFFEL_CONTEXT,
        )
        assert details["years"]["in_claim"] == ["1925"]
        assert details["years"]["unmatched"] == ["1925"]
        assert details["numbers"]["in_claim"] == []
        # 2 matched names (Eiffel, Tower) out of 3 total entities (Eiffel, Tower, 1925)
        assert score == pytest.approx(2 / 3)

    def test_currency_four_digit_amount_is_number_not_year(self, verifier: FactVerifier):
        score, details = verifier._match_entities(
            "The stipend was $2025.",
            "The stipend was $2,025.",
        )
        assert details["years"]["in_claim"] == []
        assert details["numbers"]["in_claim"] == ["$2025"]
        assert details["numbers"]["matched"] == ["$2025"]
        assert score == pytest.approx(1.0)


class TestCurrencyPercentageAndDecimalNormalization:
    """Currency, scale, percentage, and decimal forms must match/mismatch accurately."""

    def test_mismatched_scaled_currency_billions(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "Revenue was $9.8B in 2025.",
            "Revenue was $4.2B in 2025.",
        )
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        evidence = result.developer_fields["evidence"]
        assert "$9.8B" in evidence
        assert "$4.2B" in evidence

    def test_mismatched_currency_scale_b_vs_m(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "Revenue was $4.2M in 2025.",
            "Revenue was $4.2B in 2025.",
        )
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        evidence = result.developer_fields["evidence"]
        assert "$4.2M" in evidence
        assert "$4.2B" in evidence

    def test_mismatched_percentage_symbol(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The loan rate is 9.8%.",
            "The loan rate is 4.2%.",
        )
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        evidence = result.developer_fields["evidence"]
        assert "9.8%" in evidence
        assert "4.2%" in evidence

    def test_equivalent_scaled_currency_supported(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "Revenue was $4.2B in 2025.",
            "Revenue was 4.2 billion dollars in 2025.",
        )
        assert result.developer_fields["deterministic_verdict"] == "SUPPORTED"

    def test_equivalent_percentage_formats_supported(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The loan rate is 5%.",
            "The loan rate is 5 percent.",
        )
        assert result.developer_fields["deterministic_verdict"] == "SUPPORTED"

    def test_comma_and_decimal_trailing_zero_normalization(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The policy covers mold remediation up to $5000.00.",
            "The policy covers mold remediation up to $5,000.",
        )
        assert result.developer_fields["deterministic_verdict"] == "SUPPORTED"

    def test_different_currency_symbol_mismatches(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The fee is €100.",
            "The fee is $100.",
        )
        assert result.developer_fields["deterministic_verdict"] != "SUPPORTED"
        assert "€100" in result.developer_fields["evidence"]


class TestMultiEntityAndSentenceInitialCases:
    """Partial entity mismatches, sentence-initial names, paraphrases, and batch checks."""

    MULTI_CONTEXT = "Alice founded Acme in 2010 in Seattle with $5M funding."

    @pytest.mark.parametrize(
        "claim, expected_term",
        [
            ("Alice founded Acme in 2010 in Boston with $5M funding.", "Boston"),
            ("Alice founded Acme in 2012 in Seattle with $5M funding.", "2012"),
            ("Alice founded Acme in 2010 in Seattle with $9M funding.", "$9M"),
            ("Bob founded Acme in 2010 in Seattle with $5M funding.", "Bob"),
        ],
    )
    def test_multi_entity_single_contradiction_not_supported(
        self, verifier: FactVerifier, claim: str, expected_term: str
    ):
        result = verifier.verify_fact(claim, self.MULTI_CONTEXT)
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        assert expected_term in result.developer_fields["evidence"]

    def test_multi_entity_all_matching_is_supported(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "Alice founded Acme in 2010 in Seattle with $5M funding.",
            self.MULTI_CONTEXT,
        )
        assert result.developer_fields["deterministic_verdict"] == "SUPPORTED"

    def test_sentence_initial_place_substitution_caught(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "London is the capital of France.",
            "Paris is the capital of France.",
        )
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        evidence = result.developer_fields["evidence"]
        assert "London" in evidence
        assert "Paris" in evidence

    def test_legitimate_paraphrases_stay_supported(self, verifier: FactVerifier):
        r1 = verifier.verify_fact(
            "Built in 1889, the Eiffel Tower is in Paris.",
            EIFFEL_CONTEXT,
        )
        assert r1.developer_fields["deterministic_verdict"] == "SUPPORTED"

        r2 = verifier.verify_fact(
            "In 2025, revenue was $4.2B.",
            "Revenue was $4.2B in 2025.",
        )
        assert r2.developer_fields["deterministic_verdict"] == "SUPPORTED"

    def test_claim_with_year_absent_from_context_not_supported(self, verifier: FactVerifier):
        result = verifier.verify_fact(
            "The Eiffel Tower was built in 1925.",
            "The Eiffel Tower is in Paris.",
        )
        assert result.developer_fields["deterministic_verdict"] != "SUPPORTED"
        assert "1925" in result.developer_fields["evidence"]

    def test_deterministic_repeated_runs(self, verifier: FactVerifier):
        results = [
            verifier.verify_fact("The Eiffel Tower was completed in 1925.", EIFFEL_CONTEXT)
            for _ in range(3)
        ]
        first = results[0].developer_fields
        for r in results[1:]:
            assert r.developer_fields == first

    def test_llm_advisory_triggered_when_entity_mismatch_lowers_confidence(self, monkeypatch):
        verifier = FactVerifier(use_llm_fallback=True)
        called = []

        def mock_llm(claim, context, provider):
            called.append(provider)
            return {"verdict": "REFUTED", "confidence": 0.99, "reasoning": "1925 != 1889"}

        monkeypatch.setattr(verifier, "_llm_fallback", mock_llm)
        result = verifier.verify_fact(
            "The Eiffel Tower was completed in 1925.",
            EIFFEL_CONTEXT,
            provider="dummy",
        )
        assert called == ["dummy"]
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        assert any(c.name == "llm_fallback" for c in result.advisory_checks)

    def test_batch_fact_verifier_preserves_mismatch_verdicts(self):
        batch = BatchFactVerifier().verify_batch(
            [
                "The Eiffel Tower was completed in 1889.",
                "The Eiffel Tower was completed in 1925.",
                "The Eiffel Tower is in London.",
            ],
            EIFFEL_CONTEXT,
        )
        assert batch.status == DiagnosticStatus.UNVERIFIABLE
        items = batch.developer_fields["results"]
        assert items[0]["developer_fields"]["deterministic_verdict"] == "SUPPORTED"
        assert items[1]["developer_fields"]["deterministic_verdict"] == "NEUTRAL"
        assert items[2]["developer_fields"]["deterministic_verdict"] == "NEUTRAL"


class TestReviewContradictionCases:
    """Wrong claims that must never produce heuristic SUPPORTED."""

    @pytest.mark.parametrize(
        "claim, context, expected_claim_token, expected_context_token",
        [
            ("The margin was -5%.", "The margin was 5%.", "-5%", "5%"),
            ("The margin was \u22125%.", "The margin was 5%.", "\u22125%", "5%"),
            (
                "Revenue was ($5 million).",
                "Revenue was $5 million.",
                "($5 million)",
                "$5 million",
            ),
            ("The fee is .9%.", "The fee is .5%.", ".9%", ".5%"),
            ("The release is 1.2.3.", "The release is 1.2.4.", "1.2.3", "1.2.4"),
            ("Revenue was $9bn.", "Revenue was $4bn.", "$9bn", "$4bn"),
            ("The dose is 5mcg.", "The dose is 50mcg.", "5mcg", "50mcg"),
            (
                "It was built in the 1920s.",
                "It was built in the 1880s.",
                "1920s",
                "1880s",
            ),
            (
                "The fee is \u20ac100.",
                "The fee is 100 dollars.",
                "\u20ac100",
                "100 dollars",
            ),
            (
                "The fee is \u20ac100.",
                "The fee is 100 pesos.",
                "\u20ac100",
                "100",
            ),
            (
                "The cable is 5 meters long.",
                "The cable is 5 feet long.",
                "5 meters",
                "5 feet",
            ),
            (
                "The probe was built by ESA in 2010.",
                "The probe was built by NASA in 2010.",
                "ESA",
                "NASA",
            ),
            (
                "The firm was founded by McDonald in 2010.",
                "The firm was founded by MacArthur in 2010.",
                "McDonald",
                "MacArthur",
            ),
            (
                "The office is in Z\u00fcrich.",
                "The office is in Gen\u00e8ve.",
                "Z\u00fcrich",
                "Gen\u00e8ve",
            ),
            (
                "The loan rate is 7%.",
                "The loan rate is 5%. The savings rate is 7%.",
                "7%",
                "5%",
            ),
            ("The range is 5-10.", "The range is 5-12.", "10", "12"),
            (
                "The probe was built by Hope in 2010.",
                "We hope the probe was built in 2010.",
                "Hope",
                "",
            ),
        ],
    )
    def test_contradicting_claims_not_supported(
        self,
        verifier: FactVerifier,
        claim: str,
        context: str,
        expected_claim_token: str,
        expected_context_token: str,
    ):
        result = verifier.verify_fact(claim, context)
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.is_verified is False
        assert result.proof_ref is None
        assert result.developer_fields["deterministic_verdict"] != "SUPPORTED"
        assert result.developer_fields["deterministic_confidence"] < 0.7
        evidence = result.developer_fields["evidence"]
        assert expected_claim_token in evidence
        if expected_context_token:
            assert expected_context_token in evidence


class TestReviewEquivalentSupportedCases:
    """Right claims and paraphrases that must remain heuristically SUPPORTED."""

    @pytest.mark.parametrize(
        "claim, context",
        [
            ("Revenue was $5M.", "Revenue was $5,000,000."),
            ("The fee is $5k.", "The fee is $5,000."),
            (
                "Revenue was 4200 million dollars in 2025.",
                "Revenue was 4.2 billion dollars in 2025.",
            ),
            ("The warehouse holds 2025 items.", "The warehouse holds 2,025 items."),
            ("The warehouse holds 2,025 items.", "The warehouse holds 2025 items."),
            (
                "The first launch was on January 1st, 2025.",
                "The first launch was on January 1, 2025.",
            ),
            ("The road is 5 km long.", "The road is 5 kilometers long."),
            (
                "Built in 1889, the Eiffel Tower is in Paris.",
                (
                    "The Eiffel Tower is in Paris. It was completed in 1889. "
                    "Gustave Eiffel designed it."
                ),
            ),
            (
                "According to the report, revenue was $4M in 2025.",
                "Revenue was $4M in 2025, Acme said in the report.",
            ),
            ("Revenue was ($5 million).", "Revenue was -$5 million."),
            ("The range is 5-10.", "The range is 5-10."),
            ("The fee is \u20ac100.", "The fee is 100 EUR."),
            ("The release is 1.2.3.", "The release is 1.2.3."),
        ],
    )
    def test_equivalent_claims_remain_supported(
        self,
        verifier: FactVerifier,
        claim: str,
        context: str,
    ):
        result = verifier.verify_fact(claim, context)
        assert result.status == DiagnosticStatus.UNVERIFIABLE
        assert result.is_verified is False
        assert result.proof_ref is None
        assert result.developer_fields["deterministic_verdict"] == "SUPPORTED"


class TestLinearNumberMatchingAndBoundedEvidence:
    """Number matching must scale linearly and cap mismatch sentences in evidence."""

    def test_large_number_list_does_not_compare_quadratically(self, monkeypatch):
        verifier = FactVerifier(use_llm_fallback=False)
        calls = 0
        orig_numbers_match = FactVerifier._numbers_match

        def counted_match(claim_entry, context_entry):
            nonlocal calls
            calls += 1
            return orig_numbers_match(claim_entry, context_entry)

        monkeypatch.setattr(verifier, "_numbers_match", counted_match)

        n = 1000
        text = "Values: " + " ".join(str(i) for i in range(3000, 3000 + n)) + "."
        score, details = verifier._match_entities(text, text)

        assert score == pytest.approx(1.0)
        assert len(details["numbers"]["matched"]) == n
        # Linear forward + reverse index lookups perform at most 2*n comparisons
        assert calls <= 2 * n

    def test_many_mismatches_bounded_in_evidence(self, verifier: FactVerifier):
        claim = "Metrics: " + " ".join(f"{i}%" for i in range(1, 50)) + "."
        context = "Metrics: " + " ".join(f"{i + 100}%" for i in range(1, 50)) + "."
        result = verifier.verify_fact(claim, context)
        evidence = result.developer_fields["evidence"]
        assert result.developer_fields["deterministic_verdict"] == "NEUTRAL"
        expected_cap = FactVerifier._MAX_EVIDENCE_MISMATCHES
        assert evidence.count("Entity mismatch") == expected_cap
        assert "additional entity mismatch(es)" in evidence

