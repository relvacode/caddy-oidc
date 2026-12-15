package baseline

import (
	"testing"

	"github.com/relvacode/caddy-oidc/internal/option"
	"github.com/stretchr/testify/assert"
)

type InnerStruct struct {
	Field1 int
	Field2 int
}

type TestStruct struct {
	//nolint:unused
	unexportedField string

	Field1         string
	Field2, Field3 int
	Field4         bool
	Field5         []string
	Field6         map[string]string
	Field7         any
	Field8         *TestStruct
	Field9         InnerStruct
	Option         option.Optional[int]
}

func TestApply(t *testing.T) {
	t.Parallel()

	baseline := &TestStruct{
		Field1: "foo",
		Field2: 1,
		Field3: 2,
		Field4: true,
		Field5: []string{"a", "b", "c"},
		Field6: map[string]string{"a": "b", "c": "d"},
		Field7: "bar",
		Field8: &TestStruct{
			Field2: 2,
			Field3: 3,
		},
		Field9: InnerStruct{
			Field1: 1,
			Field2: 2,
		},
		Option: option.Optional[int]{IsSet: true, Value: 2},
	}

	target := &TestStruct{
		Field1: "bar",
		Field3: 3,
		Field8: &TestStruct{
			Field3: 4,
		},
		Field9: InnerStruct{
			Field2: 3,
		},
		Option: option.Optional[int]{IsSet: true, Value: 3},
	}

	Apply(target, baseline)

	assert.Equal(t, "bar", target.Field1)
	assert.Equal(t, 1, target.Field2)
	assert.Equal(t, 3, target.Field3)
	assert.Equal(t, 2, target.Field8.Field2)
	assert.Equal(t, 4, target.Field8.Field3)
	assert.Equal(t, 1, target.Field9.Field1)
	assert.Equal(t, 3, target.Field9.Field2)
	assert.Equal(t, 3, target.Option.Value)

	target.Field6["a"] = "z"

	assert.Equal(t, "b", baseline.Field6["a"])
}
