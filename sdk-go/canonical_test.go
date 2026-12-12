package qwed

// #773: the canonical JSON encoding, against the vectors the server's and the
// TypeScript SDK's tests read too (sdk-fixtures/encoding/canonical-json.json).
// Their expected outputs are written by hand from spec v1.0 section 3.3 and
// RFC 8785, not produced by an encoder, so agreeing with them is agreeing
// with the spec.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// builtText is a vector's JSON text: JSON, or JSONParts joined (each text
// repeated its times; a long run of one character in the file would read as
// a key to the secret scanner).
type builtText struct {
	JSON      *string           `json:"json"`
	JSONParts []json.RawMessage `json:"json_parts"`
}

func (b builtText) text(t *testing.T) string {
	t.Helper()
	if b.JSON != nil {
		return *b.JSON
	}
	var out strings.Builder
	for _, raw := range b.JSONParts {
		var part []any
		if err := json.Unmarshal(raw, &part); err != nil || len(part) != 2 {
			t.Fatalf("a json_parts entry is not [text, times]: %s", raw)
		}
		text, ok := part[0].(string)
		times, isNumber := part[1].(float64)
		if !ok || !isNumber {
			t.Fatalf("a json_parts entry is not [text, times]: %s", raw)
		}
		out.WriteString(strings.Repeat(text, int(times)))
	}
	return out.String()
}

type canonicalVectors struct {
	Encoding string `json:"encoding"`
	Encodes  []struct {
		builtText
		Name               string `json:"name"`
		Canonical          string `json:"canonical"`
		ProofRef           string `json:"proof_ref"`
		CanonicalReadsBack bool   `json:"canonical_reads_back"`
	} `json:"encodes"`
	Refuses []struct {
		builtText
		Name string `json:"name"`
		Why  string `json:"why"`
	} `json:"refuses"`
}

var refusalFor = map[string]error{
	"not_json":        ErrNotJSON,
	"non_finite":      ErrNonFinite,
	"inexact_integer": ErrInexactInteger,
	"lone_surrogate":  ErrLoneSurrogate,
	"duplicate_key":   ErrDuplicateKey,
}

func loadCanonicalVectors(t *testing.T) canonicalVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "sdk-fixtures", "encoding", "canonical-json.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors canonicalVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Encoding != ProofEncodingCanonicalJSON || len(vectors.Encodes) < 50 || len(vectors.Refuses) < 20 {
		t.Fatalf("the vectors are not whole: %q, %d, %d", vectors.Encoding, len(vectors.Encodes), len(vectors.Refuses))
	}
	return vectors
}

func TestCanonicalVectorsEncode(t *testing.T) {
	for _, vector := range loadCanonicalVectors(t).Encodes {
		vector := vector
		t.Run(vector.Name, func(t *testing.T) {
			text := vector.text(t)
			got, err := CanonicalJSONOfText(text)
			if err != nil || got != vector.Canonical {
				t.Fatalf("CanonicalJSONOfText(%.80q) = %q, %v; want %q", text, got, err, vector.Canonical)
			}
			ref, err := ProofRefOfJSONText(text)
			if err != nil || ref != vector.ProofRef {
				t.Fatalf("ProofRefOfJSONText = %q, %v; want %q", ref, err, vector.ProofRef)
			}
			sum := sha256.Sum256([]byte(vector.Canonical))
			if "sha256:"+hex.EncodeToString(sum[:]) != vector.ProofRef {
				t.Fatal("the vector's proof_ref is not the SHA-256 of its canonical text")
			}
			if vector.CanonicalReadsBack {
				if again, err := CanonicalJSONOfText(vector.Canonical); err != nil || again != vector.Canonical {
					t.Fatalf("the canonical text does not encode to itself: %q, %v", again, err)
				}
			}
		})
	}
}

func TestCanonicalVectorsRefuse(t *testing.T) {
	for _, vector := range loadCanonicalVectors(t).Refuses {
		vector := vector
		t.Run(vector.Name, func(t *testing.T) {
			want, known := refusalFor[vector.Why]
			if !known {
				t.Fatalf("unknown reason %q", vector.Why)
			}
			text := vector.text(t)
			got, err := CanonicalJSONOfText(text)
			if !errors.Is(err, want) || !errors.Is(err, ErrCanonicalJSON) {
				t.Fatalf("CanonicalJSONOfText(%.80q) = %q, %v; want %v", text, got, err, want)
			}
		})
	}
}

func TestCanonicalJSONOfGoValues(t *testing.T) {
	value := map[string]any{
		"b": []any{1, map[string]any{"d": true, "c": nil}},
		"a": "x", "e": "\u00e9", "n": 1e-7, "z": -0.0,
		"i": int64(1) << 53, "u": uint64(1) << 63, "f": 0.5,
	}
	got, err := CanonicalJSON(value)
	want := `{"a":"x","b":[1,{"c":null,"d":true}],"e":"` + "\u00e9" + `","f":0.5,"i":9007199254740992,"n":1e-7,"u":9223372036854776000,"z":0}`
	if err != nil || got != want {
		t.Fatalf("CanonicalJSON = %q, %v; want %q", got, err, want)
	}
	fromValue, _ := ComputeProofRef(value)
	encoded, _ := json.Marshal(value)
	fromText, _ := ProofRefOfJSONText(string(encoded))
	if fromValue != fromText || fromValue != StatementHash(want) {
		t.Fatalf("ComputeProofRef %q and ProofRefOfJSONText %q differ", fromValue, fromText)
	}
}

func TestCanonicalJSONRefusesGoValues(t *testing.T) {
	cases := []struct {
		name  string
		value any
		want  error
	}{
		{"NaN", math.NaN(), ErrNonFinite},
		{"+Inf", math.Inf(1), ErrNonFinite},
		{"-Inf", math.Inf(-1), ErrNonFinite},
		{"2^53+1 as int64", int64(1)<<53 + 1, ErrInexactInteger},
		{"max uint64", uint64(math.MaxUint64), ErrInexactInteger},
		{"min int64 + 1", int64(math.MinInt64) + 1, ErrInexactInteger},
		{"a string that is not UTF-8", "\xff", ErrUnsupportedValue},
		{"a key that is not UTF-8", map[string]any{"\xed\xa0\x80": 1}, ErrUnsupportedValue},
		{"json.Number", json.Number("1"), ErrUnsupportedValue},
		{"a struct", struct{ A int }{1}, ErrUnsupportedValue},
		{"a typed slice", []string{"a"}, ErrUnsupportedValue},
		{"a map with other keys", map[int]any{1: 1}, ErrUnsupportedValue},
		{"a pointer", new(int), ErrUnsupportedValue},
		{"a function", func() {}, ErrUnsupportedValue},
		{"a float32", float32(0.1), ErrUnsupportedValue},
		{"a nil []any", []any(nil), ErrUnsupportedValue},
		{"a nil map[string]any", map[string]any(nil), ErrUnsupportedValue},
		{"a nil []any inside", map[string]any{"a": []any(nil)}, ErrUnsupportedValue},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			if got, err := CanonicalJSON(c.value); !errors.Is(err, c.want) {
				t.Fatalf("CanonicalJSON = %q, %v; want %v", got, err, c.want)
			}
		})
	}
}

func TestExponentSaturatesBeyondAnyOffset(t *testing.T) {
	// A billion zeros after the point and an exponent of 1,000,000,001 is 1:
	// the exponent must not be clipped before the offset is added (CodeRabbit,
	// on the Rust SDK's same code). Only past 10^17 does it saturate.
	for _, c := range []struct {
		exponent string
		want     int64
	}{
		{"1000000001", 1_000_000_001},
		{"-1000000001", -1_000_000_001},
		{"+99999999999999999", 99_999_999_999_999_999},
		{"1" + strings.Repeat("0", 40), 100_000_000_000_000_000},
		{"-" + strings.Repeat("9", 40), -100_000_000_000_000_000},
		{"0000000000000000000000001", 1},
	} {
		if got := exponentOf(c.exponent); got != c.want {
			t.Fatalf("exponentOf(%q) = %d; want %d", c.exponent, got, c.want)
		}
	}
	value, err := nearestDouble("0", strings.Repeat("0", 999)+"1", "1000")
	if err != nil || value != 1 {
		t.Fatalf("0.(999 zeros)1e1000 = %v, %v; want 1", value, err)
	}
}

func TestCanonicalJSONOfTextBounds(t *testing.T) {
	cases := []struct {
		name string
		text string
		want error
	}{
		// Built here: in the vectors file a run of 40 such characters reads
		// as a key to the secret scanner.
		{"401 digits", "1" + strings.Repeat("0", 400), ErrInexactInteger},
		{"5001 digits, negative", "-" + strings.Repeat("9", 5000), ErrInexactInteger},
		{"arrays one level past the bound", strings.Repeat("[", maxCanonicalDepth+1) + strings.Repeat("]", maxCanonicalDepth+1), ErrUnsupportedValue},
		{"objects one level past the bound", strings.Repeat(`{"a":`, maxCanonicalDepth+1) + "1" + strings.Repeat("}", maxCanonicalDepth+1), ErrUnsupportedValue},
		{"text that is not UTF-8", "\"\xff\"", ErrNotJSON},
		{"an encoded surrogate, not UTF-8", "\"\xed\xa0\x80\"", ErrNotJSON},
		{"a high surrogate before a non-surrogate escape", `"\ud800\u0041"`, ErrLoneSurrogate},
		{"a high surrogate at the end", `"\ud800`, ErrLoneSurrogate},
		{"a short \\u escape", `"\u12"`, ErrNotJSON},
		{"a signed \\u escape", `"\u+123"`, ErrNotJSON},
		{"an unknown escape", `"\x41"`, ErrNotJSON},
		{"a fraction with no digits", "1.", ErrNotJSON},
		{"an exponent with no digits", "1e", ErrNotJSON},
		{"a plus sign", "+1", ErrNotJSON},
		{"truth in capitals", "TRUE", ErrNotJSON},
		{"only whitespace", " \t\r\n", ErrNotJSON},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			if got, err := CanonicalJSONOfText(c.text); !errors.Is(err, c.want) {
				t.Fatalf("CanonicalJSONOfText = %q, %v; want %v", got, err, c.want)
			}
		})
	}
	// A 5 MB fraction: read in linear time, as the double nearest it (that of
	// 1/3, which it is within 10^-5000000 of), not by exact arithmetic on
	// every digit (Gitar).
	started := time.Now()
	third, err := CanonicalJSONOfText("0." + strings.Repeat("3", 5_000_000))
	if err != nil || third != "0.3333333333333333" {
		t.Fatalf("a 5 MB fraction = %q, %v", third, err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("a 5 MB fraction took %v", elapsed)
	}
	// At the bound, with a value innermost: scalars do not count (Gitar).
	for _, deepest := range []string{
		strings.Repeat("[", maxCanonicalDepth) + strings.Repeat("]", maxCanonicalDepth),
		strings.Repeat("[", maxCanonicalDepth) + "1" + strings.Repeat("]", maxCanonicalDepth),
		strings.Repeat(`{"a":`, maxCanonicalDepth) + `"x"` + strings.Repeat("}", maxCanonicalDepth),
	} {
		if _, err := CanonicalJSONOfText(deepest); err != nil {
			t.Fatalf("nesting at the bound is refused: %v", err)
		}
	}
	// The same bounds for a Go value, with a number innermost.
	var value any = []any{1}
	for i := 1; i < maxCanonicalDepth; i++ {
		value = []any{value}
	}
	if _, err := CanonicalJSON(value); err != nil {
		t.Fatalf("a value nested %d deep is refused: %v", maxCanonicalDepth, err)
	}
	if _, err := CanonicalJSON([]any{value}); !errors.Is(err, ErrUnsupportedValue) {
		t.Fatalf("a value nested %d deep is encoded: %v", maxCanonicalDepth+1, err)
	}
}
