package vitnum

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"regexp"
	"testing"
	"time"
)

type vectors struct {
	KeyHex string `json:"jcs_commitment_key_hex"`
	JCS    []struct {
		Input      string `json:"input"`
		Canonical  string `json:"canonical"`
		Commitment string `json:"commitment"`
	} `json:"jcs"`
	HMAC []struct {
		KeyHex string `json:"key_hex"`
		Data   string `json:"data"`
		Hex    string `json:"hex"`
	} `json:"hmac_sha256"`
	RFC3339 []struct {
		Micros int64  `json:"unix_micros"`
		Text   string `json:"text"`
	} `json:"rfc3339"`
}

func load(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestJCSVectors(t *testing.T) {
	v := load(t)
	key := unhex(t, v.KeyHex)
	for i, c := range v.JCS {
		var std any
		if err := json.Unmarshal([]byte(c.Input), &std); err != nil {
			t.Fatal(err)
		}
		inputs := map[string]any{"decoded": std, "raw": json.RawMessage(c.Input)}
		for name, in := range inputs {
			got, err := Canonical(in)
			if err != nil {
				t.Fatalf("%d %s: %v", i, name, err)
			}
			if string(got) != c.Canonical {
				t.Errorf("%d %s:\n got %s\nwant %s", i, name, got, c.Canonical)
			}
			sum, err := CommitmentOf(key, in)
			if err != nil || sum != c.Commitment {
				t.Errorf("%d %s: commitment %s %v", i, name, sum, err)
			}
		}
		sum, err := Commitment(key, []byte(c.Canonical))
		if err != nil || sum != c.Commitment {
			t.Errorf("%d: commitment of canonical %s %v", i, sum, err)
		}
	}
}

func TestHMACVectors(t *testing.T) {
	for i, c := range load(t).HMAC {
		got, err := Commitment(unhex(t, c.KeyHex), []byte(c.Data))
		if err != nil || got != c.Hex {
			t.Errorf("%d: %s %v", i, got, err)
		}
	}
}

func TestRFC3339Vectors(t *testing.T) {
	for _, c := range load(t).RFC3339 {
		at := time.UnixMicro(c.Micros).In(time.FixedZone("x", 3600))
		if got := rfc3339(at); got != c.Text {
			t.Errorf("%d: %s, want %s", c.Micros, got, c.Text)
		}
	}
}

func TestRefuseNaNAndInfinity(t *testing.T) {
	for _, v := range []any{math.NaN(), math.Inf(1), math.Inf(-1), float32(math.Inf(1)), json.Number("1e400"), []any{math.NaN()}} {
		if _, err := Canonical(v); err == nil {
			t.Errorf("%v accepted", v)
		}
	}
}

func TestRefuseUnsafeIntegers(t *testing.T) {
	refused := []any{
		int64(maxSafeInt + 1), int64(-maxSafeInt - 1), uint64(maxSafeInt + 1), uint64(math.MaxUint64),
		json.Number("9007199254740992"), json.Number("-99999999999999999999"),
		json.RawMessage(`{"n":9007199254740993}`),
		map[string]any{"n": int64(math.MaxInt64)},
	}
	for _, v := range refused {
		if _, err := Canonical(v); err == nil {
			t.Errorf("%v accepted", v)
		}
	}
	accepted := map[string]any{
		"9007199254740991":  int64(maxSafeInt),
		"-9007199254740991": int64(-maxSafeInt),
		"9007199254740992":  float64(maxSafeInt + 1),
		"1e+300":            1e300,
		"42":                uint64(42),
	}
	for want, v := range accepted {
		got, err := Canonical(v)
		if err != nil || string(got) != want {
			t.Errorf("%v: %s %v", v, got, err)
		}
	}
}

func TestRefuseUnpairedSurrogates(t *testing.T) {
	refused := []any{
		"\xed\xa0\x80",
		map[string]any{"\xed\xb0\x80": 1},
		json.RawMessage(`"\ud800"`),
		json.RawMessage(`"\udc00\ud800"`),
		json.RawMessage(`{"\uD83D":1}`),
		json.RawMessage(`"\ud83d\u0041"`),
		json.RawMessage(`"\ud83d`),
		json.RawMessage("\"\xff\""),
	}
	for _, v := range refused {
		if _, err := Canonical(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	got, err := Canonical(json.RawMessage(`["\uD83D\uDE00","\\ud800","\u00e5"]`))
	if err != nil || string(got) != `["😀","\\ud800","å"]` {
		t.Errorf("%s %v", got, err)
	}
}

func TestRefuseDuplicateKeys(t *testing.T) {
	for _, raw := range []string{`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `[{"x":{"k":1,"k":1}}]`} {
		if _, err := Canonical(json.RawMessage(raw)); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
}

func TestRefuseOther(t *testing.T) {
	for _, v := range []any{
		struct{}{}, map[string]string{}, []string{}, json.RawMessage(`{`), json.RawMessage(`1 2`),
		json.RawMessage(``), json.RawMessage(`[1,}`), json.RawMessage(`{"a":}`), json.Number("x"),
		json.RawMessage(`"\uzzzz"`), json.RawMessage(`"\uD83D\uzzzz"`),
	} {
		if _, err := Canonical(v); err == nil {
			t.Errorf("%#v accepted", v)
		}
	}
}

func TestCanonicalTypes(t *testing.T) {
	cases := map[string]any{
		"null":                 nil,
		"true":                 true,
		"-1":                   int(-1),
		"-8":                   int8(-8),
		"16":                   int16(16),
		"32":                   int32(32),
		"7":                    uint(7),
		"8":                    uint8(8),
		"9":                    uint16(9),
		"10":                   uint32(10),
		"0.5":                  float32(0.5),
		"-0.001":               -0.001,
		"0":                    math.Copysign(0, -1),
		"123.45":               json.Number("123.45"),
		`"\b\f\u001f\u0000"`:   "\b\f\x1f\x00",
		`{"a":[1,{"b":null}]}`: map[string]any{"a": []any{1, map[string]any{"b": nil}}},
	}
	for want, v := range cases {
		got, err := Canonical(v)
		if err != nil || string(got) != want {
			t.Errorf("%#v: %s %v, want %s", v, got, err, want)
		}
	}
}

func TestNumbers(t *testing.T) {
	cases := map[float64]string{
		1e21: "1e+21", 1e-7: "1e-7", 123e-20: "1.23e-18", 1e20: "100000000000000000000",
		0.000001: "0.000001", -1.5e-9: "-1.5e-9", 12.5: "12.5", 5e-324: "5e-324",
		1.7976931348623157e308: "1.7976931348623157e+308", 333333333.33333329: "333333333.3333333",
	}
	for f, want := range cases {
		got, err := Canonical(f)
		if err != nil || string(got) != want {
			t.Errorf("%v: %s %v, want %s", f, got, err, want)
		}
	}
}

func TestCommitmentKey(t *testing.T) {
	if _, err := Commitment(make([]byte, 31), nil); err == nil {
		t.Error("31-byte key accepted")
	}
	if _, err := CommitmentOf(make([]byte, 31), map[string]any{}); err == nil {
		t.Error("31-byte key accepted")
	}
	if _, err := CommitmentOf(make([]byte, 32), math.NaN()); err == nil {
		t.Error("NaN accepted")
	}
}

func TestNewEventID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{40}$`)
	seen := map[string]bool{}
	for range 100 {
		id := NewEventID()
		if !re.MatchString(id) || seen[id] {
			t.Fatalf("bad or repeated id %s", id)
		}
		seen[id] = true
	}
}
