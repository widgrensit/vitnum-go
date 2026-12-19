package vitnum

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	minCommitmentKey = 32
	maxSafeInt       = 1<<53 - 1
)

// Commitment returns the lowercase hex HMAC-SHA256 of data under key, as
// Event.PayloadHash wants it. The key must be at least 32 bytes and kept by
// you, so that short or guessable content cannot be confirmed by hashing
// guesses.
func Commitment(key, data []byte) (string, error) {
	if len(key) < minCommitmentKey {
		return "", errors.New("vitnum: commitment key shorter than 32 bytes")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// CommitmentOf is Commitment of Canonical(v): a hash of content that can be
// recomputed from another copy of it in any language.
func CommitmentOf(key []byte, v any) (string, error) {
	data, err := Canonical(v)
	if err != nil {
		return "", err
	}
	return Commitment(key, data)
}

// NewEventID returns 40 random lowercase hex digits.
func NewEventID() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Canonical encodes v as RFC 8785 canonical JSON. v may be what
// encoding/json decodes into an any, or nil, bool, string, any Go integer
// or float, json.Number, map[string]any and []any, nested. A json.RawMessage
// is parsed strictly first: duplicate keys and unpaired surrogate escapes are
// refused.
//
// Refused: NaN and infinities, integers beyond 2^53-1 in magnitude, strings
// that are not valid UTF-8, and any other type.
func Canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := canonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func canonical(buf *bytes.Buffer, v any) error {
	switch v := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		buf.WriteString(strconv.FormatBool(v))
	case string:
		return str(buf, v)
	case float64:
		return float(buf, v)
	case float32:
		return float(buf, float64(v))
	case int:
		return integer(buf, int64(v))
	case int8:
		return integer(buf, int64(v))
	case int16:
		return integer(buf, int64(v))
	case int32:
		return integer(buf, int64(v))
	case int64:
		return integer(buf, v)
	case uint:
		return unsigned(buf, uint64(v))
	case uint8:
		return unsigned(buf, uint64(v))
	case uint16:
		return unsigned(buf, uint64(v))
	case uint32:
		return unsigned(buf, uint64(v))
	case uint64:
		return unsigned(buf, v)
	case json.Number:
		return number(buf, v)
	case json.RawMessage:
		parsed, err := parse(v)
		if err != nil {
			return err
		}
		return canonical(buf, parsed)
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := canonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		return object(buf, v)
	default:
		return fmt.Errorf("vitnum: canonical: unsupported type %T", v)
	}
	return nil
}

func object(buf *bytes.Buffer, m map[string]any) error {
	type entry struct {
		key   string
		units []uint16
	}
	entries := make([]entry, 0, len(m))
	for k := range m {
		if !utf8.ValidString(k) {
			return errors.New("vitnum: canonical: key is not valid UTF-8")
		}
		entries = append(entries, entry{k, utf16.Encode([]rune(k))})
	}
	slices.SortFunc(entries, func(a, b entry) int { return slices.Compare(a.units, b.units) })
	buf.WriteByte('{')
	for i, e := range entries {
		if i > 0 {
			buf.WriteByte(',')
		}
		_ = str(buf, e.key)
		buf.WriteByte(':')
		if err := canonical(buf, m[e.key]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func str(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("vitnum: canonical: string is not valid UTF-8")
	}
	buf.WriteByte('"')
	for i := range len(s) {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if c < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, c)
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func integer(buf *bytes.Buffer, n int64) error {
	if n > maxSafeInt || n < -maxSafeInt {
		return errors.New("vitnum: canonical: integer beyond 2^53-1")
	}
	buf.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func unsigned(buf *bytes.Buffer, n uint64) error {
	if n > maxSafeInt {
		return errors.New("vitnum: canonical: integer beyond 2^53-1")
	}
	buf.WriteString(strconv.FormatUint(n, 10))
	return nil
}

func number(buf *bytes.Buffer, n json.Number) error {
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		i, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("vitnum: canonical: number %q: integer beyond 2^53-1 or malformed", s)
		}
		return integer(buf, i)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("vitnum: canonical: number %q out of range or malformed", s)
	}
	return float(buf, f)
}

// float writes f as ECMAScript's Number::toString does.
func float(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("vitnum: canonical: NaN or infinity")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}
	// "d.ddde±x": digits are the shortest round-trip digits, n is the
	// position of the decimal point relative to them.
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, exp, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(exp)
	k, n := len(digits), x+1
	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		buf.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		buf.WriteString(strings.Repeat("0", -n))
		buf.WriteString(digits)
	default:
		buf.WriteByte(digits[0])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if n-1 >= 0 {
			buf.WriteByte('+')
		}
		buf.WriteString(strconv.Itoa(n - 1))
	}
	return nil
}

// parse decodes JSON text, refusing what encoding/json would silently
// change: duplicate keys, unpaired surrogate escapes and invalid UTF-8.
func parse(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("vitnum: canonical: JSON is not valid UTF-8")
	}
	if err := surrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := value(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("vitnum: canonical: trailing data after JSON value")
	}
	return v, nil
}

func value(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("vitnum: canonical: %w", err)
	}
	switch tok {
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			item, err := value(dec)
			if err != nil {
				return nil, err
			}
			list = append(list, item)
		}
		_, err := dec.Token()
		return list, err
	case json.Delim('{'):
		obj := map[string]any{}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key := tok.(string)
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("vitnum: canonical: duplicate key %q", key)
			}
			item, err := value(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = item
		}
		_, err := dec.Token()
		return obj, err
	}
	return tok, nil
}

// surrogates refuses \u escapes of a UTF-16 surrogate that is not one half
// of a high-low pair.
func surrogates(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case c == '"':
			inString = !inString
		case c == '\\' && inString:
			if i+5 < len(data) && data[i+1] == 'u' {
				u := hexUnit(data[i+2 : i+6])
				if utf16.IsSurrogate(rune(u)) {
					if u >= 0xdc00 || i+11 >= len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
						return errors.New("vitnum: canonical: unpaired surrogate")
					}
					if low := hexUnit(data[i+8 : i+12]); low < 0xdc00 || low > 0xdfff {
						return errors.New("vitnum: canonical: unpaired surrogate")
					}
					i += 6
				}
				i += 5
			} else {
				i++
			}
		}
	}
	return nil
}

func hexUnit(b []byte) uint16 {
	var u uint16
	for _, c := range b {
		u <<= 4
		switch {
		case c >= '0' && c <= '9':
			u |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			u |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			u |= uint16(c-'A') + 10
		default:
			return 0
		}
	}
	return u
}
