package qwed

// QWED's canonical JSON encoding (#773): spec v1.0 section 3.3, RFC 8785.
//
// An engine's proof_ref whose token names qwed.proof_encoding
// "canonical-json-1" is SHA-256 of its evidence in this encoding; so is a
// Verification Context document's bound payload. With these a consumer can
// rebuild one from the evidence instead of trusting it.
//
// Every value the encoding cannot hold as the server reads it is refused,
// never encoded another way. The shared vectors in
// sdk-fixtures/encoding/canonical-json.json are the test.

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ProofEncodingCanonicalJSON is the qwed.proof_encoding of a proof_ref in
// this encoding.
const ProofEncodingCanonicalJSON = "canonical-json-1"

// maxCanonicalDepth bounds how many arrays and objects may enclose one
// another, so a hostile text cannot make the reader recurse without end.
// Scalars do not count: 10,000 nested arrays holding a number are fine.
const maxCanonicalDepth = 10000

// tooDeep refuses a container opened inside depth others already.
func tooDeep(depth int) error {
	if depth >= maxCanonicalDepth {
		return fmt.Errorf("%w: arrays and objects nested more than %d deep", ErrUnsupportedValue, maxCanonicalDepth)
	}
	return nil
}

var (
	// ErrCanonicalJSON is wrapped by every refusal below.
	ErrCanonicalJSON = errors.New("qwed: canonical JSON refused")
	// ErrNotJSON: the text is not JSON (or not UTF-8).
	ErrNotJSON = fmt.Errorf("%w: not JSON", ErrCanonicalJSON)
	// ErrNonFinite: a number that is not finite.
	ErrNonFinite = fmt.Errorf("%w: a number that is not finite", ErrCanonicalJSON)
	// ErrInexactInteger: an integer no IEEE-754 double holds exactly.
	ErrInexactInteger = fmt.Errorf("%w: an integer no IEEE-754 double holds exactly", ErrCanonicalJSON)
	// ErrLoneSurrogate: a lone UTF-16 surrogate, which has no UTF-8 encoding.
	ErrLoneSurrogate = fmt.Errorf("%w: a lone UTF-16 surrogate", ErrCanonicalJSON)
	// ErrDuplicateKey: a key named twice in one object.
	ErrDuplicateKey = fmt.Errorf("%w: a key named twice in one object", ErrCanonicalJSON)
	// ErrUnsupportedValue: a value JSON has not, or nesting too deep.
	ErrUnsupportedValue = fmt.Errorf("%w: a value JSON has not", ErrCanonicalJSON)
)

// CanonicalJSON returns value in the canonical encoding: no whitespace,
// object keys sorted by UTF-16 code units, non-ASCII kept as it is (no
// Unicode normalization), numbers as RFC 8785 writes them (1.0 is 1, -0 is 0).
//
// It takes nil, bool, string (valid UTF-8), float64, the integer kinds (an
// integer no double holds exactly is refused), and []any and map[string]any
// of these. Anything else is refused with ErrUnsupportedValue: marshal such a
// value to JSON text and call CanonicalJSONOfText. Refused because a Go value
// would say two things: a float32 (0.1 as a float32 is 0.100000001490116...
// as a double, and encoding/json writes it "0.1"), and a nil []any or
// map[string]any (encoding/json writes null; say []any{}, map[string]any{}
// or nil); json.Number, structs and other types too.
func CanonicalJSON(value any) (string, error) {
	var out strings.Builder
	if err := encodeCanonical(&out, value, 0); err != nil {
		return "", err
	}
	return out.String(), nil
}

// CanonicalJSONOfText returns the canonical encoding of the JSON value text
// holds, read as the server reads it (canonical_json_of_json_text).
//
// Use this, not encoding/json, for JSON text: encoding/json keeps the last
// value of a key named twice, replaces a lone surrogate with U+FFFD, and
// reads 9007199254740993 into a float64 as 9007199254740992, so it would
// encode text that says something else. A number written without a fraction
// or exponent is an integer and must be exact; one with either is rounded to
// the nearest double, as in every language.
//
// Canonical text is not always valid input: the canonical encoding of 2^64
// is 18446744073709552000, an integer no double holds exactly. Hash stored
// canonical text as it is (StatementHash); do not read it back.
func CanonicalJSONOfText(text string) (string, error) {
	if !utf8.ValidString(text) {
		return "", fmt.Errorf("%w: the text is not UTF-8", ErrNotJSON)
	}
	r := &canonicalReader{text: text}
	r.space()
	value, err := r.value(0)
	if err != nil {
		return "", err
	}
	r.space()
	if r.at != len(text) {
		return "", r.fail("text after the JSON value")
	}
	return CanonicalJSON(value)
}

// ComputeProofRef returns sha256:<hex> of CanonicalJSON(value).
func ComputeProofRef(value any) (string, error) {
	text, err := CanonicalJSON(value)
	if err != nil {
		return "", err
	}
	return StatementHash(text), nil
}

// ProofRefOfJSONText returns sha256:<hex> of CanonicalJSONOfText(text).
func ProofRefOfJSONText(text string) (string, error) {
	canonical, err := CanonicalJSONOfText(text)
	if err != nil {
		return "", err
	}
	return StatementHash(canonical), nil
}

// ---------------------------------------------------------------- encoding

// depth is how many arrays and objects enclose value.
func encodeCanonical(out *strings.Builder, value any, depth int) error {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if v {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case string:
		return encodeCanonicalString(out, v)
	case float64:
		return encodeCanonicalNumber(out, v)
	case int:
		return encodeCanonicalInt(out, big.NewInt(int64(v)))
	case int8:
		return encodeCanonicalInt(out, big.NewInt(int64(v)))
	case int16:
		return encodeCanonicalInt(out, big.NewInt(int64(v)))
	case int32:
		return encodeCanonicalInt(out, big.NewInt(int64(v)))
	case int64:
		return encodeCanonicalInt(out, big.NewInt(v))
	case uint:
		return encodeCanonicalInt(out, new(big.Int).SetUint64(uint64(v)))
	case uint8:
		return encodeCanonicalInt(out, new(big.Int).SetUint64(uint64(v)))
	case uint16:
		return encodeCanonicalInt(out, new(big.Int).SetUint64(uint64(v)))
	case uint32:
		return encodeCanonicalInt(out, new(big.Int).SetUint64(uint64(v)))
	case uint64:
		return encodeCanonicalInt(out, new(big.Int).SetUint64(v))
	case []any:
		if v == nil {
			return fmt.Errorf("%w: a nil []any (say []any{} or nil)", ErrUnsupportedValue)
		}
		if err := tooDeep(depth); err != nil {
			return err
		}
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := encodeCanonical(out, item, depth+1); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		if v == nil {
			return fmt.Errorf("%w: a nil map[string]any (say map[string]any{} or nil)", ErrUnsupportedValue)
		}
		if err := tooDeep(depth); err != nil {
			return err
		}
		return encodeCanonicalObject(out, v, depth)
	default:
		return fmt.Errorf("%w: %T", ErrUnsupportedValue, value)
	}
	return nil
}

func encodeCanonicalObject(out *strings.Builder, value map[string]any, depth int) error {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	// RFC 8785 sorts keys by their UTF-16 code units, not by UTF-8 bytes
	// (which order as code points).
	units := make(map[string][]uint16, len(keys))
	for _, key := range keys {
		units[key] = utf16.Encode([]rune(key))
	}
	sort.Slice(keys, func(i, j int) bool { return lessUTF16(units[keys[i]], units[keys[j]]) })
	out.WriteByte('{')
	for i, key := range keys {
		if i > 0 {
			out.WriteByte(',')
		}
		if err := encodeCanonicalString(out, key); err != nil {
			return err
		}
		out.WriteByte(':')
		if err := encodeCanonical(out, value[key], depth+1); err != nil {
			return err
		}
	}
	out.WriteByte('}')
	return nil
}

func lessUTF16(a, b []uint16) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

func encodeCanonicalString(out *strings.Builder, value string) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: a string that is not UTF-8", ErrUnsupportedValue)
	}
	// What RFC 8785 asks, as JSON.stringify writes it: " and \ escaped,
	// \b \f \n \r \t, other characters below U+0020 as lowercase \u00xx,
	// everything else as it is (unlike encoding/json, which escapes <, >, &,
	// U+2028 and U+2029).
	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(out, `\u%04x`, r)
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
	return nil
}

func encodeCanonicalInt(out *strings.Builder, value *big.Int) error {
	asDouble, accuracy := new(big.Float).SetInt(value).Float64()
	if accuracy != big.Exact || math.IsInf(asDouble, 0) {
		return fmt.Errorf("%w: %s", ErrInexactInteger, value.String())
	}
	return encodeCanonicalNumber(out, asDouble)
}

// encodeCanonicalNumber writes value as ECMAScript's Number::toString does,
// RFC 8785's number form: the shortest digits that read back as the same
// double, fixed-point from 1e-6 up to 1e21, an exponent otherwise.
func encodeCanonicalNumber(out *strings.Builder, value float64) error {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return ErrNonFinite
	}
	if value == 0 {
		out.WriteByte('0') // -0 too
		return nil
	}
	if value < 0 {
		out.WriteByte('-')
		value = -value
	}
	// The shortest round-trip digits, as d.ddddde±x.
	shortest := strconv.FormatFloat(value, 'e', -1, 64)
	mantissa, exponent, _ := strings.Cut(shortest, "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	power, err := strconv.Atoi(exponent)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrUnsupportedValue, shortest)
	}
	k := len(digits)
	n := power + 1 // the value is 0.digits × 10^n
	switch {
	case k <= n && n <= 21:
		out.WriteString(digits)
		out.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		out.WriteString(digits[:n])
		out.WriteByte('.')
		out.WriteString(digits[n:])
	case -6 < n && n <= 0:
		out.WriteString("0.")
		out.WriteString(strings.Repeat("0", -n))
		out.WriteString(digits)
	default:
		out.WriteByte(digits[0])
		if k > 1 {
			out.WriteByte('.')
			out.WriteString(digits[1:])
		}
		out.WriteByte('e')
		if n-1 >= 0 {
			out.WriteByte('+')
		}
		out.WriteString(strconv.Itoa(n - 1))
	}
	return nil
}

// ---------------------------------------------------------------- reading

type canonicalReader struct {
	text string
	at   int
}

func (r *canonicalReader) fail(why string) error {
	return fmt.Errorf("%w at byte %d: %s", ErrNotJSON, r.at, why)
}

func (r *canonicalReader) space() {
	for r.at < len(r.text) {
		switch r.text[r.at] {
		case ' ', '\t', '\n', '\r':
			r.at++
		default:
			return
		}
	}
}

// depth is how many arrays and objects enclose the value read here.
func (r *canonicalReader) value(depth int) (any, error) {
	if r.at >= len(r.text) {
		return nil, r.fail("no JSON value")
	}
	switch c := r.text[r.at]; {
	case c == '{':
		return r.object(depth)
	case c == '[':
		return r.array(depth)
	case c == '"':
		return r.string()
	case strings.HasPrefix(r.text[r.at:], "true"):
		r.at += 4
		return true, nil
	case strings.HasPrefix(r.text[r.at:], "false"):
		r.at += 5
		return false, nil
	case strings.HasPrefix(r.text[r.at:], "null"):
		r.at += 4
		return nil, nil
	default:
		return r.number()
	}
}

func (r *canonicalReader) object(depth int) (any, error) {
	if err := tooDeep(depth); err != nil {
		return nil, err
	}
	r.at++
	value := map[string]any{}
	r.space()
	if r.at < len(r.text) && r.text[r.at] == '}' {
		r.at++
		return value, nil
	}
	for {
		r.space()
		if r.at >= len(r.text) || r.text[r.at] != '"' {
			return nil, r.fail("an object key must be a string")
		}
		key, err := r.string()
		if err != nil {
			return nil, err
		}
		if _, seen := value[key]; seen {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		r.space()
		if err := r.expect(':'); err != nil {
			return nil, err
		}
		r.space()
		member, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		value[key] = member
		r.space()
		if r.at < len(r.text) && r.text[r.at] == ',' {
			r.at++
			continue
		}
		if err := r.expect('}'); err != nil {
			return nil, err
		}
		return value, nil
	}
}

func (r *canonicalReader) array(depth int) (any, error) {
	if err := tooDeep(depth); err != nil {
		return nil, err
	}
	r.at++
	items := []any{}
	r.space()
	if r.at < len(r.text) && r.text[r.at] == ']' {
		r.at++
		return items, nil
	}
	for {
		r.space()
		item, err := r.value(depth + 1)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
		r.space()
		if r.at < len(r.text) && r.text[r.at] == ',' {
			r.at++
			continue
		}
		if err := r.expect(']'); err != nil {
			return nil, err
		}
		return items, nil
	}
}

func (r *canonicalReader) expect(c byte) error {
	if r.at >= len(r.text) || r.text[r.at] != c {
		return r.fail("expected " + string(c))
	}
	r.at++
	return nil
}

func (r *canonicalReader) string() (string, error) {
	r.at++
	var out strings.Builder
	for {
		if r.at >= len(r.text) {
			return "", r.fail("a string is not closed")
		}
		c := r.text[r.at]
		switch {
		case c == '"':
			r.at++
			return out.String(), nil
		case c < 0x20:
			return "", r.fail("a control character must be escaped")
		case c != '\\':
			out.WriteByte(c)
			r.at++
			continue
		}
		if r.at+1 >= len(r.text) {
			return "", r.fail("an escape is not finished")
		}
		escape := r.text[r.at+1]
		if escape == 'u' {
			unit, err := r.hex4(r.at + 2)
			if err != nil {
				return "", err
			}
			r.at += 6
			if err := r.surrogate(&out, unit); err != nil {
				return "", err
			}
			continue
		}
		simple, ok := map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}[escape]
		if !ok {
			return "", r.fail("an unknown escape")
		}
		out.WriteByte(simple)
		r.at += 2
	}
}

// surrogate writes the character a \u escape names, joining a surrogate
// pair; a lone surrogate is refused, as it has no UTF-8 encoding.
func (r *canonicalReader) surrogate(out *strings.Builder, unit rune) error {
	switch {
	case unit >= 0xd800 && unit <= 0xdbff:
		if !strings.HasPrefix(r.text[r.at:], `\u`) {
			return ErrLoneSurrogate
		}
		low, err := r.hex4(r.at + 2)
		if err != nil {
			return err
		}
		if low < 0xdc00 || low > 0xdfff {
			return ErrLoneSurrogate
		}
		r.at += 6
		out.WriteRune(utf16.DecodeRune(unit, low))
	case unit >= 0xdc00 && unit <= 0xdfff:
		return ErrLoneSurrogate
	default:
		out.WriteRune(unit)
	}
	return nil
}

func (r *canonicalReader) hex4(at int) (rune, error) {
	if at+4 > len(r.text) {
		return 0, r.fail(`\u takes four hex digits`)
	}
	value, err := strconv.ParseUint(r.text[at:at+4], 16, 16)
	if err != nil || strings.ContainsAny(r.text[at:at+4], "+-_") {
		return 0, r.fail(`\u takes four hex digits`)
	}
	return rune(value), nil
}

func (r *canonicalReader) number() (any, error) {
	start := r.at
	negative := r.at < len(r.text) && r.text[r.at] == '-'
	if negative {
		r.at++
	}
	intStart := r.at
	switch {
	case r.at < len(r.text) && r.text[r.at] == '0':
		r.at++
	case r.at < len(r.text) && r.text[r.at] >= '1' && r.text[r.at] <= '9':
		r.digits()
	default:
		r.at = start
		return nil, r.fail("not a JSON value")
	}
	intDigits := r.text[intStart:r.at]
	integer := true
	fracDigits := ""
	if r.at < len(r.text) && r.text[r.at] == '.' {
		integer = false
		r.at++
		fracStart := r.at
		if r.digits() == 0 {
			return nil, r.fail("a fraction needs digits")
		}
		fracDigits = r.text[fracStart:r.at]
	}
	exponent := ""
	if r.at < len(r.text) && (r.text[r.at] == 'e' || r.text[r.at] == 'E') {
		integer = false
		r.at++
		expStart := r.at
		if r.at < len(r.text) && (r.text[r.at] == '+' || r.text[r.at] == '-') {
			r.at++
		}
		if r.digits() == 0 {
			return nil, r.fail("an exponent needs digits")
		}
		exponent = r.text[expStart:r.at]
	}
	literal := r.text[start:r.at]
	if integer {
		return exactInteger(literal)
	}
	value, err := nearestDouble(intDigits, fracDigits, exponent)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, literal)
	}
	if negative {
		value = -value
	}
	return value, nil
}

// exactInteger reads an integer literal: exactly, or not at all. It is
// checked as a double first, so a huge literal is refused before it is read
// as a big integer.
func exactInteger(literal string) (any, error) {
	value, err := strconv.ParseFloat(literal, 64)
	if err != nil || math.IsInf(value, 0) {
		return nil, fmt.Errorf("%w: %s", ErrInexactInteger, literal)
	}
	exact, ok := new(big.Int).SetString(literal, 10)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrInexactInteger, literal)
	}
	if back, _ := new(big.Float).SetFloat64(value).Int(nil); back.Cmp(exact) != 0 {
		return nil, fmt.Errorf("%w: %s", ErrInexactInteger, literal)
	}
	return value, nil
}

// nearestDouble is the double nearest the decimal intDigits.fracDigits ?
// 10^exponent, rounded once, half to even, as Python's float() and
// JavaScript's Number() give it for any length. strconv.ParseFloat is not
// used on the literal itself: it caps an exponent at 10,000, so
// "0." + 99,999 zeros + "1e100000", which is 1, read as 0. It gets the
// significant digits and the point's position instead, both bounded.
func nearestDouble(intDigits, fracDigits, exponent string) (float64, error) {
	all := intDigits + fracDigits
	significant := strings.TrimRight(strings.TrimLeft(all, "0"), "0")
	if significant == "" {
		return 0, nil
	}
	leadingZeros := len(all) - len(strings.TrimLeft(all, "0"))
	// The value is 0.significant ? 10^point.
	point := int64(len(intDigits)-leadingZeros) + exponentOf(exponent)
	switch {
	case point >= 310: // at least 10^309, beyond the largest double
		return 0, ErrNonFinite
	case point <= -324: // below 10^-324, under half the smallest double
		return 0, nil
	}
	// 767 significant digits settle any halfway case for a double; past
	// them, digits matter only as "something nonzero follows". significant
	// has no trailing zeros, so a dropped tail is nonzero: keep 780 digits
	// and a sticky 1. That stays within the 800 strconv reads exactly, the
	// exponent is bounded above, and the work is linear in the text.
	if len(significant) > maxSignificantDigits {
		significant = significant[:maxSignificantDigits] + "1"
	}
	value, err := strconv.ParseFloat("0."+significant+"e"+strconv.FormatInt(point, 10), 64)
	if math.IsInf(value, 0) {
		return 0, ErrNonFinite
	}
	if err != nil {
		return 0, ErrNotJSON
	}
	return value, nil
}

const maxSignificantDigits = 780

// exponentOf reads an exponent's digits, saturating at 10^17: no text is
// long enough for the point's offset (at most its length) to bring such a
// value back into a double's range, and the sum stays within an int64.
func exponentOf(exponent string) int64 {
	if exponent == "" {
		return 0
	}
	sign := int64(1)
	switch exponent[0] {
	case '-':
		sign = -1
		exponent = exponent[1:]
	case '+':
		exponent = exponent[1:]
	}
	exponent = strings.TrimLeft(exponent, "0")
	if len(exponent) > 17 {
		return sign * 100_000_000_000_000_000
	}
	value, _ := strconv.ParseInt("0"+exponent, 10, 64)
	return sign * value
}

func (r *canonicalReader) digits() int {
	start := r.at
	for r.at < len(r.text) && r.text[r.at] >= '0' && r.text[r.at] <= '9' {
		r.at++
	}
	return r.at - start
}
