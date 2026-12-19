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
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	minCommitmentKey = 32
	maxSafeInt       = 1<<53 - 1
	maxDepth         = 1000
)

var (
	errUTF8  = errors.New("vitnum: string is not valid UTF-8")
	errDepth = errors.New("vitnum: nested deeper than 1000 levels, or a cycle")
	// numberGrammar is RFC 8259's number.
	numberGrammar = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
	escapes       [0x20]string
)

func init() {
	for c := range escapes {
		escapes[c] = fmt.Sprintf(`\u%04x`, c)
	}
	escapes['\b'], escapes['\t'], escapes['\n'], escapes['\f'], escapes['\r'] = `\b`, `\t`, `\n`, `\f`, `\r`
}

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
// refused. Any other value, such as a struct or map[string]string, is
// encoded with encoding/json and then parsed the same strict way. A float32
// is taken at its own shortest digits, as encoding/json writes it.
//
// Refused: NaN and infinities, integers beyond 2^53-1 in magnitude, strings
// that are not valid UTF-8, json.Number values that are not JSON numbers,
// nesting deeper than 1000 levels and cyclic values.
func Canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := canonical(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// depth counts the arrays and objects around v.
func canonical(buf *bytes.Buffer, v any, depth int) error {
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
		f, _ := strconv.ParseFloat(strconv.FormatFloat(float64(v), 'g', -1, 32), 64)
		return float(buf, f)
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
		parsed, err := parse(v, depth)
		if err != nil {
			return err
		}
		return canonical(buf, parsed, depth)
	case []any:
		if depth >= maxDepth {
			return errDepth
		}
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := canonical(buf, item, depth+1); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		return object(buf, v, depth)
	default:
		if err := walk(reflect.ValueOf(v), depth); err != nil {
			return err
		}
		data, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("vitnum: canonical: %w", err)
		}
		return canonical(buf, json.RawMessage(data), depth)
	}
	return nil
}

// walk refuses strings that are not valid UTF-8, which encoding/json would
// silently replace, and nesting deeper than maxDepth, which a cycle reaches.
func walk(v reflect.Value, depth int) error {
	if depth > maxDepth {
		return errDepth
	}
	switch v.Kind() {
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return errUTF8
		}
	case reflect.Interface:
		if !v.IsNil() {
			return walk(v.Elem(), depth)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			return walk(v.Elem(), depth+1)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			if err := walk(it.Key(), depth+1); err != nil {
				return err
			}
			if err := walk(it.Value(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := range v.Len() {
			if err := walk(v.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			f := t.Field(i)
			if (f.IsExported() || f.Anonymous) && f.Tag.Get("json") != "-" {
				if err := walk(v.Field(i), depth+1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func object(buf *bytes.Buffer, m map[string]any, depth int) error {
	if depth >= maxDepth {
		return errDepth
	}
	type entry struct {
		key   string
		units []uint16
	}
	entries := make([]entry, 0, len(m))
	for k := range m {
		if !utf8.ValidString(k) {
			return errUTF8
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
		if err := canonical(buf, m[e.key], depth+1); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func str(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errUTF8
	}
	buf.WriteByte('"')
	for i := range len(s) {
		switch c := s[i]; {
		case c < 0x20:
			buf.WriteString(escapes[c])
		case c == '"' || c == '\\':
			buf.WriteByte('\\')
			buf.WriteByte(c)
		default:
			buf.WriteByte(c)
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
	if !numberGrammar.MatchString(s) {
		return fmt.Errorf("vitnum: canonical: %q is not a JSON number", s)
	}
	if !strings.ContainsAny(s, ".eE") {
		i, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("vitnum: canonical: integer %s beyond 2^53-1", s)
		}
		return integer(buf, i)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("vitnum: canonical: number %s out of range", s)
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
func parse(data []byte, depth int) (any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("vitnum: canonical: JSON is not valid UTF-8")
	}
	if err := surrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := value(dec, depth)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("vitnum: canonical: trailing data after JSON value")
	}
	return v, nil
}

func value(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("vitnum: canonical: %w", err)
	}
	if (tok == json.Delim('[') || tok == json.Delim('{')) && depth >= maxDepth {
		return nil, errDepth
	}
	switch tok {
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			item, err := value(dec, depth+1)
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
			item, err := value(dec, depth+1)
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
