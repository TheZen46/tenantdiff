// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package trace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
)

// FlattenJSON decodes raw JSON using json.Decoder.UseNumber() so 64-bit integers above 2^53
// retain exact lexical precision, and returns leaves sorted deterministically by canonical path.
func FlattenJSON(raw []byte) ([]JSONLeaf, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("decode json: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing tokens after JSON value")
	}

	var leaves []JSONLeaf
	flattenValue("$", root, &leaves)
	return leaves, nil
}

func flattenValue(path string, v any, out *[]JSONLeaf) {
	switch val := v.(type) {
	case map[string]any:
		if len(val) == 0 {
			return
		}
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			flattenValue(path+"."+k, val[k], out)
		}
	case []any:
		elemPath := path + "[*]"
		for _, item := range val {
			flattenValue(elemPath, item, out)
		}
	case string:
		*out = append(*out, JSONLeaf{Path: path, Type: LeafString, Value: val})
	case json.Number:
		*out = append(*out, JSONLeaf{Path: path, Type: LeafNumber, Value: val.String()})
	case bool:
		*out = append(*out, JSONLeaf{Path: path, Type: LeafBool, Value: strconv.FormatBool(val)})
	case nil:
		*out = append(*out, JSONLeaf{Path: path, Type: LeafNull, Value: "null"})
	}
}
