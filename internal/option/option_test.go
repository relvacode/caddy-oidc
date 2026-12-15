package option

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testStruct struct {
	Int      Optional[int]    `json:"int,omitzero"`
	String   Optional[string] `json:"string,omitzero"`
	NoOmit   Optional[int]    `json:"no_omit"`
	Untagged Optional[bool]
}

func TestOptional_MarshalJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		input  testStruct
		expect string
	}{
		{
			name:   "unset",
			input:  testStruct{},
			expect: `{"no_omit":null,"Untagged":null}`,
		},
		{
			name: "set to zero values",
			input: testStruct{
				Int:      Optional[int]{IsSet: true},
				String:   Optional[string]{IsSet: true},
				NoOmit:   Optional[int]{IsSet: true},
				Untagged: Optional[bool]{IsSet: true},
			},
			expect: `{"int":0,"string":"","no_omit":0,"Untagged":false}`,
		},
		{
			name: "set to non-zero values",
			input: testStruct{
				Int:      Optional[int]{IsSet: true, Value: 5},
				String:   Optional[string]{IsSet: true, Value: "abc"},
				NoOmit:   Optional[int]{IsSet: true, Value: 7},
				Untagged: Optional[bool]{IsSet: true, Value: true},
			},
			expect: `{"int":5,"string":"abc","no_omit":7,"Untagged":true}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			t.Run("pointer", func(t *testing.T) {
				t.Parallel()

				input := tt.input

				b, err := json.Marshal(&input)
				require.NoError(t, err)
				assert.JSONEq(t, tt.expect, string(b))
			})

			t.Run("value", func(t *testing.T) {
				t.Parallel()

				b, err := json.Marshal(tt.input)
				require.NoError(t, err)
				assert.JSONEq(t, tt.expect, string(b))
			})
		})
	}
}

func TestOptional_MarshalJSON_Standalone(t *testing.T) {
	t.Parallel()

	set := Optional[int]{IsSet: true, Value: 3}
	unset := Optional[int]{}

	tests := []struct {
		name   string
		input  any
		expect string
	}{
		{name: "set pointer", input: &set, expect: `3`},
		{name: "set value", input: set, expect: `3`},
		{name: "unset pointer", input: &unset, expect: `null`},
		{name: "unset value", input: unset, expect: `null`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, err := json.Marshal(tt.input)
			require.NoError(t, err)
			assert.JSONEq(t, tt.expect, string(b))
		})
	}
}

func TestOptional_UnmarshalJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		expect    testStruct
		shouldErr bool
	}{
		{
			name:   "missing fields are unset",
			input:  `{}`,
			expect: testStruct{},
		},
		{
			name:   "null is unset",
			input:  `{"int":null,"string":null,"no_omit":null,"Untagged":null}`,
			expect: testStruct{},
		},
		{
			name:  "zero values are set",
			input: `{"int":0,"string":"","no_omit":0,"Untagged":false}`,
			expect: testStruct{
				Int:      Optional[int]{IsSet: true},
				String:   Optional[string]{IsSet: true},
				NoOmit:   Optional[int]{IsSet: true},
				Untagged: Optional[bool]{IsSet: true},
			},
		},
		{
			name:  "non-zero values are set",
			input: `{"int":5,"string":"abc","no_omit":7,"Untagged":true}`,
			expect: testStruct{
				Int:      Optional[int]{IsSet: true, Value: 5},
				String:   Optional[string]{IsSet: true, Value: "abc"},
				NoOmit:   Optional[int]{IsSet: true, Value: 7},
				Untagged: Optional[bool]{IsSet: true, Value: true},
			},
		},
		{
			name:      "type mismatch",
			input:     `{"int":"abc"}`,
			shouldErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var actual testStruct

			err := json.Unmarshal([]byte(tt.input), &actual)
			if tt.shouldErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.expect, actual)
		})
	}
}

func TestOptional_RoundTrip(t *testing.T) {
	t.Parallel()

	inputs := []testStruct{
		{},
		{Int: Optional[int]{IsSet: true}},
		{Int: Optional[int]{IsSet: true, Value: 5}, String: Optional[string]{IsSet: true, Value: "abc"}},
	}

	for _, input := range inputs {
		t.Run("pointer", func(t *testing.T) {
			t.Parallel()

			in := input

			b, err := json.Marshal(&in)
			require.NoError(t, err)

			var out testStruct
			require.NoError(t, json.Unmarshal(b, &out))
			assert.Equal(t, input, out)
		})

		t.Run("value", func(t *testing.T) {
			t.Parallel()

			b, err := json.Marshal(input)
			require.NoError(t, err)

			var out testStruct
			require.NoError(t, json.Unmarshal(b, &out))
			assert.Equal(t, input, out)
		})
	}
}
