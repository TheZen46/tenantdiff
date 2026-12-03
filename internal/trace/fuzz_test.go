// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"bytes"
	"testing"
)

func FuzzParseReader(f *testing.F) {
	f.Add([]byte(`{"actor":"tenant_a","method":"GET","url":"http://127.0.0.1:8080/api/items/1","status":200,"res_body":{"id":1,"name":"acme"},"schema_v":1}` + "\n"))
	f.Add([]byte(`{"actor":"tenant_a","method":"POST","url":"/items","status":201,"req_body":"{\"a\":1}","res_body":"[]"}` + "\n"))
	f.Add([]byte(`{invalid json}` + "\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = ParseReader(bytes.NewReader(data), ParseOptions{
			StrictSecrets:   false,
			BaseURLOverride: "http://127.0.0.1:8080",
		})
	})
}

func FuzzFlattenJSON(f *testing.F) {
	f.Add([]byte(`{"id":9007199254740993,"nested":{"arr":[{"k":"v"},null,true,false,42]}}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		leaves, err := FlattenJSON(data)
		if err != nil {
			return
		}
		for _, l := range leaves {
			if l.Path == "" {
				t.Fatalf("empty JSON path in leaf: %+v", l)
			}
		}
	})
}
