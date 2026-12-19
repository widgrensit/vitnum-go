package vitnum

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"regexp"
	"strings"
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
	Depth struct {
		Max      int      `json:"max_containers"`
		Accepted []string `json:"accepted"`
		Refused  []string `json:"refused"`
	} `json:"jcs_depth"`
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
		make(chan int), func() {}, complex(1, 2), json.RawMessage(`{`), json.RawMessage(`1 2`),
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

func TestFloat32(t *testing.T) {
	cases := map[float32]string{0.1: "0.1", 3.14: "3.14", 1e-7: "1e-7", 16777216: "16777216", -2.5: "-2.5"}
	for f, want := range cases {
		got, err := Canonical(f)
		if err != nil || string(got) != want {
			t.Errorf("%v: %s %v, want %s", f, got, err, want)
		}
	}
	got, err := Canonical(struct{ F float32 }{0.1})
	if err != nil || string(got) != `{"F":0.1}` {
		t.Errorf("%s %v", got, err)
	}
}

func TestNumberGrammar(t *testing.T) {
	for _, n := range []string{"+1", "01", "-01", "1.", ".5", "0x1p3", "0X1.8P1", "1_0", " 1", "1 ", "-", "1e", "1e+", "Infinity", "NaN", ""} {
		if _, err := Canonical(json.Number(n)); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
	accepted := map[string]string{"-0": "0", "1E+2": "100", "0.5e-3": "0.0005", "-12.5": "-12.5", "0": "0"}
	for n, want := range accepted {
		got, err := Canonical(json.Number(n))
		if err != nil || string(got) != want {
			t.Errorf("%q: %s %v", n, got, err)
		}
	}
}

type tagged struct {
	B      string            `json:"b"`
	A      []int             `json:"a"`
	Skip   string            `json:"-"`
	Nested map[string]string `json:"nested,omitempty"`
	hidden string
}

type count int

func TestOtherTypes(t *testing.T) {
	cases := []struct {
		v    any
		want string
	}{
		{[]string{"b", "a"}, `["b","a"]`},
		{map[string]string{"b": "1", "a": "<&>"}, `{"a":"<&>","b":"1"}`},
		{tagged{B: "x", A: []int{3, 1}, Skip: "\xff", hidden: "\xff"}, `{"a":[3,1],"b":"x"}`},
		{&tagged{Nested: map[string]string{"k": "v"}}, `{"a":null,"b":"","nested":{"k":"v"}}`},
		{count(5), `5`},
		{(*tagged)(nil), `null`},
		{struct{}{}, `{}`},
		{map[string]any{"in": map[string]int{"z": 1, "y": 2}}, `{"in":{"y":2,"z":1}}`},
	}
	for _, c := range cases {
		got, err := Canonical(c.v)
		if err != nil || string(got) != c.want {
			t.Errorf("%#v: %s %v, want %s", c.v, got, err, c.want)
		}
	}
	key := make([]byte, 32)
	a, err := CommitmentOf(key, map[string]string{"a": "1"})
	b, _ := CommitmentOf(key, map[string]any{"a": "1"})
	if err != nil || a != b {
		t.Errorf("%s %s %v", a, b, err)
	}
	refused := []any{
		tagged{B: "\xff"},
		map[string]string{"\xff": "x"},
		[]string{"\xed\xa0\x80"},
		map[string]int64{"n": maxSafeInt + 1},
		struct{ F float64 }{math.NaN()},
		map[string]any{"c": make(chan int)},
	}
	for _, v := range refused {
		if _, err := Canonical(v); err == nil {
			t.Errorf("%#v accepted", v)
		}
	}
}

func nested(levels int) (any, string) {
	var v any = []any{}
	for range levels - 1 {
		v = []any{v}
	}
	return v, strings.Repeat("[", levels) + strings.Repeat("]", levels)
}

type node struct{ Next *node }

func TestDepth(t *testing.T) {
	ok, raw := nested(maxDepth)
	for _, v := range []any{ok, json.RawMessage(raw)} {
		if got, err := Canonical(v); err != nil || string(got) != raw {
			t.Errorf("%d levels refused: %v", maxDepth, err)
		}
	}
	deep, deepRaw := nested(maxDepth + 1)
	obj := map[string]any{}
	for range maxDepth {
		obj = map[string]any{"a": obj}
	}
	cyc := []any{nil}
	cyc[0] = cyc
	self := map[string]any{}
	self["self"] = self
	loop := &node{}
	loop.Next = loop
	for _, v := range []any{deep, json.RawMessage(deepRaw), json.RawMessage(strings.Replace(deepRaw, "[]", `[{}]`, 1)), obj, cyc, self, loop, []any{loop}} {
		if _, err := Canonical(v); err == nil {
			t.Errorf("too deep or cyclic value accepted")
		}
	}
}

func TestControlCharacters(t *testing.T) {
	var b strings.Builder
	for c := range 0x20 {
		b.WriteByte(byte(c))
	}
	b.WriteString("\x7f\"\\/\u2028")
	got, err := Canonical(b.String())
	want := `"\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f` +
		`\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f` +
		"\x7f\\\"\\\\/\u2028\""
	if err != nil || string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestDepthVectors(t *testing.T) {
	v := load(t)
	if v.Depth.Max != maxDepth {
		t.Fatalf("vectors say %d containers", v.Depth.Max)
	}
	arrays := func(n int, inner any) any {
		for range n {
			inner = []any{inner}
		}
		return inner
	}
	objects := func(n int) any {
		var inner any = 1
		for range n {
			inner = map[string]any{"a": inner}
		}
		return inner
	}
	accepted := []struct {
		v    any
		want string
	}{
		{arrays(1000, 1), strings.Repeat("[", 1000) + "1" + strings.Repeat("]", 1000)},
		{objects(1000), strings.Repeat(`{"a":`, 1000) + "1" + strings.Repeat("}", 1000)},
		{arrays(999, []any{}), strings.Repeat("[", 1000) + strings.Repeat("]", 1000)},
	}
	if len(accepted) != len(v.Depth.Accepted) {
		t.Fatalf("%d accepted vectors", len(v.Depth.Accepted))
	}
	for i, c := range accepted {
		got, err := Canonical(c.v)
		if err != nil || string(got) != c.want {
			t.Errorf("accepted %d: %v", i, err)
		}
	}
	refused := []any{arrays(1001, 1), objects(1001)}
	if len(refused) != len(v.Depth.Refused) {
		t.Fatalf("%d refused vectors", len(v.Depth.Refused))
	}
	for i, r := range refused {
		if _, err := Canonical(r); !errors.Is(err, errDepth) {
			t.Errorf("refused %d: %v", i, err)
		}
	}
}
