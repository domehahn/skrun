package main

import (
	"encoding/base64"
	"encoding/json"
)

// receiptPayload returns the signed payload of a v2 receipt envelope (production receipts are DSSE since WP4), or b itself for a v1 receipt.
func receiptPayload(b []byte) []byte {
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
	}
	if json.Unmarshal(b, &env) == nil && env.PayloadType != "" {
		if raw, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
			return raw
		}
	}
	return b
}
