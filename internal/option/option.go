// Package option provides a type for optional values that differentiate between zero values and unset values.
package option

import (
	"encoding/json"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// Optional is a value of T type whose zero value is not considered unset.
// Enables the zero value to be significant when IsSet is true.
type Optional[T any] struct {
	Value T
	IsSet bool
}

//goland:noinspection GoMixedReceiverTypes
func (o Optional[T]) IsZero() bool { return !o.IsSet }

func (o *Optional[T]) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*o = Optional[T]{}

		return nil
	}

	err := json.Unmarshal(b, &o.Value)
	if err != nil {
		return err
	}

	o.IsSet = true

	return nil
}

//goland:noinspection GoMixedReceiverTypes
func (o Optional[T]) MarshalJSON() ([]byte, error) {
	if o.IsZero() {
		return []byte("null"), nil
	}

	return json.Marshal(o.Value)
}

func (o *Optional[T]) SetTo(v T) {
	o.Value = v
	o.IsSet = true
}

func (o *Optional[T]) OrElse(v T) T {
	if o.IsZero() {
		return v
	}

	return o.Value
}

// Flag parses a boolean flag from the caddyfile.
// If there is no argument, the flag is set to true.
// If there is an argument, it must be "on" or "off".
func Flag(o *Optional[bool], d *caddyfile.Dispenser) error {
	if !d.NextArg() {
		o.SetTo(true)

		return nil
	}

	switch d.Val() {
	case "on":
		o.SetTo(true)
	case "off":
		o.SetTo(false)
	default:
		return d.ArgErr()
	}

	if d.NextArg() {
		return d.ArgErr()
	}

	return nil
}
