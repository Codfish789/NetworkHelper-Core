package v1

import (
	"bytes"
	"encoding/json"
)

// UnmarshalJSON preserves the difference between an omitted tlsCheck (unchanged)
// and an explicit null (inherit). Typed clients can also send clearTlsCheck.
func (p *RulePatch) UnmarshalJSON(data []byte) error {
	type fields RulePatch
	var wire struct {
		fields
		TLS json.RawMessage `json:"tlsCheck"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return err
	}
	result := RulePatch(wire.fields)
	if len(wire.TLS) > 0 {
		if bytes.Equal(bytes.TrimSpace(wire.TLS), []byte("null")) {
			result.ClearTLSCheck = true
		} else if err := json.Unmarshal(wire.TLS, &result.TLSCheck); err != nil {
			return err
		}
	}
	*p = result
	return nil
}
