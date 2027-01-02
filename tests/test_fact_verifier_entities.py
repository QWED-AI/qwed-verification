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
