package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// maxFloatDigits is the longest integer literal that always survives a round trip through float64.
const maxFloatDigits = 15

// DecodeEvent decodes one JSON log event without rounding large integers.
func DecodeEvent(data []byte) (map[string]any, error) {
	var ev map[string]any
	if err := unmarshalExact(data, &ev); err != nil {
		return nil, err
	}
	normalizeNumbers(ev)
	return ev, nil
}

// DecodeEvents decodes a JSON array of log events without rounding large integers.
func DecodeEvents(data []byte) ([]map[string]any, error) {
	var evs []map[string]any
	if err := unmarshalExact(data, &evs); err != nil {
		return nil, err
	}
	for _, ev := range evs {
		normalizeNumbers(ev)
	}
	return evs, nil
}

// DecodeNextEvent is DecodeEvent for the next value in a stream.
func DecodeNextEvent(dec *json.Decoder) (map[string]any, error) {
	dec.UseNumber()
	var ev map[string]any
	if err := dec.Decode(&ev); err != nil {
		return nil, err
	}
	normalizeNumbers(ev)
	return ev, nil
}

func unmarshalExact(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

// normalizeNumbers replaces each json.Number in place with a float64, or an int64 for integers too long for
// one, so policy expressions still see real numbers. Numbers that fit neither stay as json.Number.
func normalizeNumbers(v any) any {
	switch val := v.(type) {
	case json.Number:
		s := val.String()
		if len(s) > maxFloatDigits && !strings.ContainsAny(s, ".eE") {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				return n
			}
			return val
		}
		if f, err := val.Float64(); err == nil {
			return f
		}
		return val
	case map[string]any:
		for k, elem := range val {
			switch elem.(type) {
			case json.Number, map[string]any, []any:
				val[k] = normalizeNumbers(elem)
			}
		}
		return val
	case []any:
		for i, elem := range val {
			val[i] = normalizeNumbers(elem)
		}
		return val
	default:
		return v
	}
}

// integerText returns the plain decimal digits of a non-negative integer value of any numeric type.
func integerText(v any) (string, bool) {
	switch val := v.(type) {
	case float64:
		if val < 0 || val != math.Trunc(val) || val >= 1<<53 {
			return "", false
		}
		return strconv.FormatInt(int64(val), 10), true
	case int:
		return strconv.Itoa(val), val >= 0
	case int64:
		return strconv.FormatInt(val, 10), val >= 0
	case json.Number:
		s := val.String()
		return s, s != "" && strings.Trim(s, "0123456789") == ""
	default:
		return "", false
	}
}

// ValueText formats a field value as text, writing integers in full rather than in exponent form so that a
// number and its string form hash to the same token.
func ValueText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if s, ok := integerText(v); ok {
		return s
	}
	return fmt.Sprint(v)
}

// ScrubNumber checks an integer value for PII that is all digits (cards, personnummer, fødselsnummer).
// When found is true, scrubbed replaces the number.
func ScrubNumber(v any, actionFor func(PIIType) string) (scrubbed string, piiCounts map[PIIType]int, found bool) {
	s, ok := integerText(v)
	if !ok || len(s) < 10 {
		return "", nil, false
	}
	if len(s) == 10 {
		// A fødselsnummer for days 01-09 loses its leading zero when stored as a number.
		s = "0" + s
	}
	scrubbed, _, piiCounts = ScrubText(s, actionFor)
	return scrubbed, piiCounts, len(piiCounts) > 0
}
