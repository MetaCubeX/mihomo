package structure

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
)

var (
	decoder         = NewDecoder(Option{TagName: "test"})
	weakTypeDecoder = NewDecoder(Option{TagName: "test", WeaklyTypedInput: true})
)

type Baz struct {
	Foo int    `test:"foo"`
	Bar string `test:"bar"`
}

type BazSlice struct {
	Foo int      `test:"foo"`
	Bar []string `test:"bar"`
}

type BazOptional struct {
	Foo int    `test:"foo,omitempty"`
	Bar string `test:"bar,omitempty"`
}

func TestStructure_Basic(t *testing.T) {
	rawMap := map[string]any{
		"foo":   1,
		"bar":   "test",
		"extra": false,
	}

	goal := &Baz{
		Foo: 1,
		Bar: "test",
	}

	s := &Baz{}
	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, goal, s)
}

func TestStructure_Slice(t *testing.T) {
	rawMap := map[string]any{
		"foo": 1,
		"bar": []string{"one", "two"},
	}

	goal := &BazSlice{
		Foo: 1,
		Bar: []string{"one", "two"},
	}

	s := &BazSlice{}
	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, goal, s)
}

func TestStructure_Optional(t *testing.T) {
	rawMap := map[string]any{
		"foo": 1,
	}

	goal := &BazOptional{
		Foo: 1,
	}

	s := &BazOptional{}
	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, goal, s)
}

func TestStructure_MissingKey(t *testing.T) {
	rawMap := map[string]any{
		"foo": 1,
	}

	s := &Baz{}
	err := decoder.Decode(rawMap, s)
	assert.NotNilf(t, err, "should throw error: %#v", s)
}

func TestStructure_ParamError(t *testing.T) {
	rawMap := map[string]any{}
	s := Baz{}
	err := decoder.Decode(rawMap, s)
	assert.NotNilf(t, err, "should throw error: %#v", s)
}

func TestStructure_SliceTypeError(t *testing.T) {
	rawMap := map[string]any{
		"foo": 1,
		"bar": []int{1, 2},
	}

	s := &BazSlice{}
	err := decoder.Decode(rawMap, s)
	assert.NotNilf(t, err, "should throw error: %#v", s)
}

func TestStructure_WeakType(t *testing.T) {
	rawMap := map[string]any{
		"foo": "1",
		"bar": []int{1},
	}

	goal := &BazSlice{
		Foo: 1,
		Bar: []string{"1"},
	}

	s := &BazSlice{}
	err := weakTypeDecoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, goal, s)
}

func TestStructure_WeakTypeFloatToString(t *testing.T) {
	rawMap := map[string]any{
		"foo": 1,
		"bar": []any{1.5, 2024.12, float32(0.25), 100.0, -3.75},
	}

	goal := &BazSlice{
		Foo: 1,
		Bar: []string{"1.5", "2024.12", "0.25", "100", "-3.75"},
	}

	s := &BazSlice{}
	err := weakTypeDecoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, goal, s)
}

func TestStructure_Nest(t *testing.T) {
	rawMap := map[string]any{
		"foo": 1,
	}

	goal := BazOptional{
		Foo: 1,
	}

	s := &struct {
		BazOptional
	}{}
	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, s.BazOptional, goal)
}

func TestStructure_DoubleNest(t *testing.T) {
	rawMap := map[string]any{
		"bar": map[string]any{
			"foo": 1,
		},
	}

	goal := BazOptional{
		Foo: 1,
	}

	s := &struct {
		Bar struct {
			BazOptional
		} `test:"bar"`
	}{}
	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, s.Bar.BazOptional, goal)
}

func TestStructure_Remain(t *testing.T) {
	rawMap := map[string]any{
		"foo":   1,
		"bar":   "test",
		"extra": false,
	}

	goal := &Baz{
		Foo: 1,
		Bar: "test",
	}

	s := &struct {
		Baz
		Remain map[string]any `test:",remain"`
	}{}
	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, *goal, s.Baz)
	assert.Equal(t, map[string]any{"extra": false}, s.Remain)
}

func TestStructure_SliceNilValue(t *testing.T) {
	rawMap := map[string]any{
		"foo": 1,
		"bar": []any{"bar", nil},
	}

	goal := &BazSlice{
		Foo: 1,
		Bar: []string{"bar", ""},
	}

	s := &BazSlice{}
	err := weakTypeDecoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, goal.Bar, s.Bar)

	s = &BazSlice{}
	err = decoder.Decode(rawMap, s)
	assert.NotNil(t, err)
}

func TestStructure_SliceNilValueComplex(t *testing.T) {
	rawMap := map[string]any{
		"bar": []any{map[string]any{"bar": "foo"}, nil},
	}

	s := &struct {
		Bar []map[string]any `test:"bar"`
	}{}

	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Nil(t, s.Bar[1])

	ss := &struct {
		Bar []Baz `test:"bar"`
	}{}

	err = decoder.Decode(rawMap, ss)
	assert.NotNil(t, err)
}

func TestStructure_SliceCap(t *testing.T) {
	rawMap := map[string]any{
		"foo": []string{},
	}

	s := &struct {
		Foo []string `test:"foo,omitempty"`
		Bar []string `test:"bar,omitempty"`
	}{}

	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.NotNil(t, s.Foo) // structure's Decode will ensure value not nil when input has value even it was set an empty array
	assert.Nil(t, s.Bar)
}

func TestStructure_Base64(t *testing.T) {
	rawMap := map[string]any{
		"foo": "AQID",
	}

	s := &struct {
		Foo []byte `test:"foo"`
	}{}

	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, []byte{1, 2, 3}, s.Foo)
}

func TestStructure_Pointer(t *testing.T) {
	rawMap := map[string]any{
		"foo": "foo",
	}

	s := &struct {
		Foo *string `test:"foo,omitempty"`
		Bar *string `test:"bar,omitempty"`
	}{}

	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.NotNil(t, s.Foo)
	assert.Equal(t, "foo", *s.Foo)
	assert.Nil(t, s.Bar)
}

func TestStructure_PointerStruct(t *testing.T) {
	rawMap := map[string]any{
		"foo": "foo",
	}

	s := &struct {
		Foo *string `test:"foo,omitempty"`
		Bar *Baz    `test:"bar,omitempty"`
	}{}

	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.NotNil(t, s.Foo)
	assert.Equal(t, "foo", *s.Foo)
	assert.Nil(t, s.Bar)
}

type num struct {
	a int
}

func (n *num) UnmarshalText(text []byte) (err error) {
	n.a, err = strconv.Atoi(string(text))
	return
}

func TestStructure_TextUnmarshaller(t *testing.T) {
	rawMap := map[string]any{
		"num":     "255",
		"num_p":   "127",
		"num_arr": []string{"1", "2", "3"},
	}

	s := &struct {
		Num    num   `test:"num"`
		NumP   *num  `test:"num_p"`
		NumArr []num `test:"num_arr"`
	}{}

	err := decoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, 255, s.Num.a)
	assert.NotNil(t, s.NumP)
	assert.Equal(t, s.NumP.a, 127)
	assert.Equal(t, s.NumArr, []num{{1}, {2}, {3}})

	// test WeaklyTypedInput
	rawMap["num"] = 256
	err = decoder.Decode(rawMap, s)
	assert.NotNilf(t, err, "should throw error: %#v", s)
	err = weakTypeDecoder.Decode(rawMap, s)
	assert.Nil(t, err)
	assert.Equal(t, 256, s.Num.a)

	// test invalid input
	rawMap["num_p"] = "abc"
	err = decoder.Decode(rawMap, s)
	assert.NotNilf(t, err, "should throw error: %#v", s)
}

func TestStructure_Null(t *testing.T) {
	rawMap := map[string]any{
		"opt": map[string]any{
			"bar": nil,
		},
	}

	s := struct {
		Opt struct {
			Bar string `test:"bar,optional"`
		} `test:"opt,optional"`
	}{}

	err := decoder.Decode(rawMap, &s)
	assert.Nil(t, err)
	assert.Equal(t, s.Opt.Bar, "")
}

func TestStructure_Ignore(t *testing.T) {
	rawMap := map[string]any{
		"-": "newData",
	}

	s := struct {
		MustIgnore string `test:"-"`
	}{MustIgnore: "oldData"}

	err := decoder.Decode(rawMap, &s)
	assert.Nil(t, err)
	assert.Equal(t, s.MustIgnore, "oldData")

	// test omitempty
	delete(rawMap, "-")
	err = decoder.Decode(rawMap, &s)
	assert.Nil(t, err)
	assert.Equal(t, s.MustIgnore, "oldData")
}

func TestStructure_IgnoreInNest(t *testing.T) {
	rawMap := map[string]any{
		"-": "newData",
	}

	type TP struct {
		MustIgnore string `test:"-"`
	}

	s := struct {
		TP
	}{TP{MustIgnore: "oldData"}}

	err := decoder.Decode(rawMap, &s)
	assert.Nil(t, err)
	assert.Equal(t, s.MustIgnore, "oldData")

	// test omitempty
	delete(rawMap, "-")
	err = decoder.Decode(rawMap, &s)
	assert.Nil(t, err)
	assert.Equal(t, s.MustIgnore, "oldData")
}

func TestStructure_FieldTagOptions(t *testing.T) {
	type nested struct {
		Host     string `test:"host"`
		Optional string `test:",,unknown,omitempty"`
		Ignored  string `test:"-"`
	}
	var out struct {
		Endpoint *nested        `test:"endpoint,squash,remain"`
		Unused   map[string]any `test:",remain,squash"`
	}
	out.Endpoint = &nested{}
	raw := map[string]any{"HOST": "localhost", "extra": 3}
	assert.NoError(t, decoder.Decode(raw, &out))
	assert.Equal(t, &nested{Host: "localhost"}, out.Endpoint)
	assert.Equal(t, map[string]any{"extra": 3}, out.Unused)
	delete(raw, "HOST")
	assert.EqualError(t, decoder.Decode(raw, &out), "'' has unset fields: host")
}

func BenchmarkDecodeStructTags(b *testing.B) {
	type target struct {
		Name    string `test:"name"`
		Host    string `test:"host"`
		Port    int    `test:"port"`
		TLS     bool   `test:"tls,omitempty"`
		Network string `test:"network,omitempty"`
		Timeout int    `test:"timeout,omitempty"`
		Ignored string `test:"-"`
	}
	for _, tc := range []struct {
		name string
		data map[string]any
	}{
		{"required", map[string]any{"name": "test", "host": "localhost", "port": 443}},
		{"all", map[string]any{"name": "test", "host": "localhost", "port": 443, "tls": true, "network": "tcp", "timeout": 30}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				var out target
				if err := decoder.Decode(tc.data, &out); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
