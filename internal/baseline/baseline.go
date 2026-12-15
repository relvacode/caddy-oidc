// Package baseline provides a mechanism for applying baseline overrides to Go structs
package baseline

import (
	"reflect"

	"github.com/huandu/go-clone"
)

//nolint:gochecknoglobals
var isZeroType = reflect.TypeOf((*interface {
	IsZero() bool
})(nil)).Elem()

func isByReferenceMutable(t reflect.Type) bool {
	return t.Kind() == reflect.Pointer || t.Kind() == reflect.Interface || t.Kind() == reflect.Map || t.Kind() == reflect.Slice
}

func hasCustomIsZero(t reflect.Type) bool {
	return t.Implements(isZeroType) || reflect.PointerTo(t).Implements(isZeroType)
}

func canMergeStruct(dstField, srcField reflect.Value) bool {
	if srcField.IsZero() || hasCustomIsZero(dstField.Type()) {
		return false
	}

	if dstField.Kind() == reflect.Struct && srcField.Kind() == reflect.Struct {
		return true
	}

	return dstField.Kind() == reflect.Pointer &&
		srcField.Kind() == reflect.Pointer &&
		dstField.Type().Elem().Kind() == reflect.Struct &&
		srcField.Type().Elem().Kind() == reflect.Struct &&
		!srcField.IsNil()
}

func mergeStruct(dstField, srcField reflect.Value) {
	if dstField.Kind() == reflect.Pointer {
		if dstField.IsNil() {
			dstField.Set(reflect.New(dstField.Type().Elem()))
		}

		apply(dstField.Elem(), srcField.Elem())

		return
	}

	apply(dstField, srcField)
}

func apply(dstVal, srcVal reflect.Value) {
	for i := range dstVal.NumField() {
		var (
			dstField = dstVal.Field(i)
			srcField = srcVal.Field(i)
		)

		if !dstField.CanSet() {
			continue
		}

		if canMergeStruct(dstField, srcField) {
			mergeStruct(dstField, srcField)

			continue
		}

		if !dstField.IsZero() || srcField.IsZero() {
			continue
		}

		// Source value type is passed by reference and has interior mutability, clone it
		if isByReferenceMutable(srcField.Type()) {
			srcField = reflect.ValueOf(clone.Clone(srcField.Interface()))
		}

		dstField.Set(srcField)
	}
}

// Apply applies a baseline to the destination struct.
//
// For every field in the destination struct that is not set to its zero value,
// it sets the corresponding field in the destination struct to the value in the source struct.
// The value of the source struct is cloned if it contains a pass-by-reference type with interior mutability
// so that the original source value is not modified by changes to the applied baseline in the destination struct.
//
// If the struct field is itself a struct, it recursively applies the baseline to the struct field.
//
// Only directly exported fields are considered.
func Apply[T any](dst, src *T) {
	var (
		dstVal = reflect.ValueOf(dst).Elem()
		srcVal = reflect.ValueOf(src).Elem()
	)

	apply(dstVal, srcVal)
}
