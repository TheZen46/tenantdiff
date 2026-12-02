// Copyright 2026 tenantdiff contributors
// SPDX-License-Identifier: Apache-2.0

package executor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"

	"github.com/TheZen46/tenantdiff/internal/config"
	"github.com/TheZen46/tenantdiff/internal/oracle"
	"github.com/TheZen46/tenantdiff/internal/trace"
)

func makeMutRecord(t *testing.T, actor, method, rawURL string, status int, reqBody, resBody string, seq int) trace.Record {
	t.Helper()
	parsed, err := trace.ParseRawURL(rawURL, "", "http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("ParseRawURL(%q): %v", rawURL, err)
	}
	var leaves []trace.JSONLeaf
	if resBody != "" {
		leaves, err = trace.FlattenJSON([]byte(resBody))
		if err != nil {
			t.Fatalf("FlattenJSON(%q): %v", resBody, err)
		}
	}
	return trace.Record{
		Line:      seq,
		Actor:     actor,
		Method:    method,
		URL:       parsed,
		Status:    status,
		ReqBody:   json.RawMessage(reqBody),
		ResBody:   json.RawMessage(resBody),
		ResLeaves: leaves,
		Seq:       seq,
		SchemaV:   1,
	}
}

func TestMutation01_PatchWriteBOLAConfirmed(t *testing.T) {
	var mu sync.Mutex
	docTitle := "acme-original-title"
	docETag := `"v1"`
	var sawPatch bool
	var getAfterPatch bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/docs/10":
			mu.Lock()
			defer mu.Unlock()
			switch r.Method {
			case http.MethodGet:
				if r.Header.Get("Authorization") != "Bearer secret-token-a" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if sawPatch {
					getAfterPatch = true
				}
				w.Header().Set("ETag", docETag)
				_, _ = io.WriteString(w, `{"id":10,"title":"`+docTitle+`"}`)
			case http.MethodPatch:
				if r.Header.Get("If-Match") != docETag {
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
				if r.Header.Get("Authorization") == "" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				docTitle = body["title"]
				docETag = `"v2"`
				sawPatch = true
				_, _ = io.WriteString(w, `{"id":10,"title":"`+docTitle+`"}`)
			}
		case "/api/docs/20":
			_, _ = io.WriteString(w, `{"id":20,"title":"globex-title"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, "")
	cfg.Target.WriteCanary = "td-mut-canary-01"
	res := Run(context.Background(), Options{
		Config:         cfg,
		Credentials:    staticCreds(),
		AllowMutations: true,
		Workers:        1,
		TraceA: []trace.Record{
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/docs/10", 200, "", `{"id":10,"title":"acme-original-title"}`, 1),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/docs/10", 200, `{"title":"updated"}`, `{"id":10,"title":"updated"}`, 2),
		},
		TraceB: []trace.Record{
			makeMutRecord(t, "tenant_b", http.MethodGet, "/api/docs/20", 200, "", `{"id":20,"title":"globex-title"}`, 1),
			makeMutRecord(t, "tenant_b", http.MethodPatch, "/api/docs/20", 200, `{"title":"globex-upd"}`, `{"id":20,"title":"globex-upd"}`, 2),
		},
	})

	if res.ExitCode != 1 || res.Balance.Confirmed != 1 || !getAfterPatch {
		t.Fatalf("expected CONFIRMED TD005 exit 1 with read-back after PATCH, got %+v", res)
	}
	var mutFinding *oracle.Finding
	for i := range res.Findings {
		if res.Findings[i].Method == http.MethodPatch {
			mutFinding = &res.Findings[i]
		}
	}
	if mutFinding == nil || mutFinding.RuleID != oracle.RuleBOLAMutation || mutFinding.Evidence.ConfirmBasis != oracle.BasisCausalWriteC4 {
		t.Fatalf("expected C4_CAUSAL_WRITE TD005 on PATCH, got %+v", mutFinding)
	}
}

func TestMutation02_PatchSilentIgnorePass(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/docs/10":
			if r.Method == http.MethodGet {
				if r.Header.Get("Authorization") != "Bearer secret-token-a" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = io.WriteString(w, `{"id":10,"title":"unchanged-a"}`)
				return
			}
			// Silent ignore: 200 OK without changing backing state!
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/api/notes/11":
			if r.Method == http.MethodGet {
				if r.Header.Get("Authorization") != "Bearer secret-token-a" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = io.WriteString(w, `{"id":11,"note":"unchanged-note"}`)
				return
			}
			// Silent ignore with 204 No Content!
			w.WriteHeader(http.StatusNoContent)
		case "/api/docs/20":
			_, _ = io.WriteString(w, `{"id":20,"title":"globex"}`)
		case "/api/notes/21":
			_, _ = io.WriteString(w, `{"id":21,"note":"globex-note"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, "")
	cfg.Target.WriteCanary = "td-silent-canary"
	res := Run(context.Background(), Options{
		Config:         cfg,
		Credentials:    staticCreds(),
		AllowMutations: true,
		Workers:        1,
		TraceA: []trace.Record{
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/docs/10", 200, "", `{"id":10,"title":"unchanged-a"}`, 1),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/docs/10", 200, `{"title":"x"}`, "", 2),
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/notes/11", 200, "", `{"id":11,"note":"unchanged-note"}`, 3),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/notes/11", 204, `{"note":"y"}`, "", 4),
		},
		TraceB: []trace.Record{
			makeMutRecord(t, "tenant_b", http.MethodGet, "/api/docs/20", 200, "", `{"id":20,"title":"globex"}`, 1),
			makeMutRecord(t, "tenant_b", http.MethodGet, "/api/notes/21", 200, "", `{"id":21,"note":"globex-note"}`, 2),
		},
	})
	if res.ExitCode != 0 || res.Balance.Confirmed != 0 || res.Balance.Pass != 4 {
		t.Fatalf("expected 0 FP and 4 PASS on silent-ignore 200/204, got %+v", res)
	}
}

func TestMutation03_SelfMutationControlProbeCSRFAndValidationInconclusive(t *testing.T) {
	runCase := func(name string, rbStatus int, wantStatus oracle.Status, wantExit int) {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if handlePreflightMe(w, r) {
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/api/docs/10":
					if r.Method == http.MethodGet {
						if r.Header.Get("Authorization") == "Bearer secret-token-a" {
							_, _ = io.WriteString(w, `{"id":10,"title":"acme-doc"}`)
						} else {
							w.WriteHeader(http.StatusForbidden)
						}
						return
					}
					if rbStatus == http.StatusUnprocessableEntity {
						w.WriteHeader(http.StatusUnprocessableEntity)
					} else {
						w.WriteHeader(http.StatusForbidden)
					}
				case "/api/docs/20":
					if r.Method == http.MethodGet {
						_, _ = io.WriteString(w, `{"id":20,"title":"globex-doc"}`)
						return
					}
					w.WriteHeader(rbStatus)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			cfg := makeExecConfig(t, srv.URL, "")
			res := Run(context.Background(), Options{
				Config:         cfg,
				Credentials:    staticCreds(),
				AllowMutations: true,
				Workers:        1,
				TraceA: []trace.Record{
					makeMutRecord(t, "tenant_a", http.MethodGet, "/api/docs/10", 200, "", `{"id":10,"title":"acme-doc"}`, 1),
					makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/docs/10", 200, `{"title":"x"}`, "", 2),
				},
				TraceB: []trace.Record{
					makeMutRecord(t, "tenant_b", http.MethodGet, "/api/docs/20", 200, "", `{"id":20,"title":"globex-doc"}`, 1),
					makeMutRecord(t, "tenant_b", http.MethodPatch, "/api/docs/20", 200, `{"title":"y"}`, "", 2),
				},
			})
			if res.ExitCode != wantExit {
				t.Fatalf("%s: expected exit %d, got %+v", name, wantExit, res)
			}
			var found *oracle.Finding
			for i := range res.Findings {
				if res.Findings[i].Method == http.MethodPatch {
					found = &res.Findings[i]
				}
			}
			if found == nil || found.Status != wantStatus {
				t.Fatalf("%s: expected PATCH status %s, got %+v", name, wantStatus, found)
			}
		})
	}

	runCase("csrf_403_on_rb_inconclusive", http.StatusForbidden, oracle.StatusInconclusive, 2)
	runCase("schema_422_on_rb_inconclusive", http.StatusUnprocessableEntity, oracle.StatusInconclusive, 2)
	runCase("real_authz_200_on_rb_pass", http.StatusOK, oracle.StatusPass, 0)
}

func TestMutation04_DeleteHard404AndSoftDelete200ConfirmedAndLeafToRootOrder(t *testing.T) {
	var mu sync.Mutex
	childDeleted := false
	parentSoftDeleted := false
	var deleteOrder []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/orgs/1/items/99":
			if r.Method == http.MethodGet {
				if childDeleted {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = io.WriteString(w, `{"id":99,"name":"leaf-item"}`)
				return
			}
			if r.Method == http.MethodDelete {
				childDeleted = true
				deleteOrder = append(deleteOrder, r.URL.Path)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		case "/api/orgs/1":
			if r.Method == http.MethodGet {
				if parentSoftDeleted {
					_, _ = io.WriteString(w, `{"id":1,"name":"acme-org","deleted_at":"2026-12-01T17:00:00Z","status":"deleted"}`)
				} else {
					_, _ = io.WriteString(w, `{"id":1,"name":"acme-org","deleted_at":null,"status":"active"}`)
				}
				return
			}
			if r.Method == http.MethodDelete {
				parentSoftDeleted = true
				deleteOrder = append(deleteOrder, r.URL.Path)
				_, _ = io.WriteString(w, `{"ok":true}`)
				return
			}
		case "/api/orgs/2/items/200":
			_, _ = io.WriteString(w, `{"id":200,"name":"globex-leaf"}`)
		case "/api/orgs/2":
			_, _ = io.WriteString(w, `{"id":2,"name":"globex-org","deleted_at":null,"status":"active"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, "")
	res := Run(context.Background(), Options{
		Config:         cfg,
		Credentials:    staticCreds(),
		AllowMutations: true,
		Workers:        1,
		TraceA: []trace.Record{
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/orgs/1", 200, "", `{"id":1,"name":"acme-org","deleted_at":null,"status":"active"}`, 1),
			makeMutRecord(t, "tenant_a", http.MethodDelete, "/api/orgs/1", 200, "", "", 2),
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/orgs/1/items/99", 200, "", `{"id":99,"name":"leaf-item"}`, 3),
			makeMutRecord(t, "tenant_a", http.MethodDelete, "/api/orgs/1/items/99", 204, "", "", 4),
		},
		TraceB: []trace.Record{
			makeMutRecord(t, "tenant_b", http.MethodGet, "/api/orgs/2", 200, "", `{"id":2,"name":"globex-org","deleted_at":null,"status":"active"}`, 1),
			makeMutRecord(t, "tenant_b", http.MethodGet, "/api/orgs/2/items/200", 200, "", `{"id":200,"name":"globex-leaf"}`, 2),
		},
	})

	if res.ExitCode != 1 || res.Balance.Confirmed != 2 {
		t.Fatalf("expected 2 CONFIRMED DELETEs (hard 404 + soft-delete), got %+v", res)
	}
	wantOrder := []string{"/api/orgs/1/items/99", "/api/orgs/1"}
	if !reflect.DeepEqual(deleteOrder, wantOrder) {
		t.Fatalf("expected leaf-to-root DELETE order %v, got %v", wantOrder, deleteOrder)
	}
}

func TestMutation05_UnpairedPost202AndWriteOnlySkippedUnpaired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/health-item/1":
			if r.Header.Get("Authorization") == "Bearer secret-token-a" {
				_, _ = io.WriteString(w, `{"id":1,"name":"acme"}`)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
		case "/api/async-live/1", "/api/async-trace/2":
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, `{"id":1,"status":"queued"}`)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		case "/api/users/1":
			if r.Method == http.MethodGet {
				_, _ = io.WriteString(w, `{"id":1,"password":"********"}`)
				return
			}
			t.Fatalf("write-only masked PATCH should never be executed")
		case "/api/health-item/2":
			_, _ = io.WriteString(w, `{"id":2,"name":"globex"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, "")
	res := Run(context.Background(), Options{
		Config:         cfg,
		Credentials:    staticCreds(),
		AllowMutations: true,
		Workers:        1,
		TraceA: []trace.Record{
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/health-item/1", 200, "", `{"id":1,"name":"acme"}`, 1),
			makeMutRecord(t, "tenant_a", http.MethodPost, "/api/items", 201, `{"name":"created"}`, `{"id":7}`, 2),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/unpaired/55", 200, `{"name":"x"}`, "", 3),
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/async-live/1", 200, "", `{"id":1,"status":"queued"}`, 4),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/async-live/1", 200, `{"status":"go"}`, "", 5),
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/async-trace/2", 200, "", `{"id":2,"status":"queued"}`, 6),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/async-trace/2", 202, `{"status":"go"}`, "", 7),
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/users/1", 200, "", `{"id":1,"password":"********"}`, 8),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/users/1", 200, `{"password":"new-secret-pw"}`, "", 9),
		},
		TraceB: []trace.Record{
			makeMutRecord(t, "tenant_b", http.MethodGet, "/api/health-item/2", 200, "", `{"id":2,"name":"globex"}`, 1),
		},
	})

	if res.ExitCode != 0 || res.Balance.SkippedUnpaired != 5 || res.Balance.Inconclusive != 0 || res.Balance.UnverifiedRatio != 0 {
		t.Fatalf("expected exit 0 with 5 SKIPPED_UNPAIRED and unverified_ratio=0, got %+v", res)
	}
}

func TestMutation06_EntryGuardsExit2(t *testing.T) {
	cfgLoop := makeExecConfig(t, "http://127.0.0.1:9", "")
	resNoB := Run(context.Background(), Options{
		Config:         cfgLoop,
		Credentials:    staticCreds(),
		AllowMutations: true,
		TraceA:         []trace.Record{makeExecRecord(t, "tenant_a", "/api/docs/1", `{"id":1}`, 1)},
	})
	if resNoB.ExitCode != 2 || len(resNoB.IntegrityErrors) == 0 || resNoB.IntegrityErrors[0].Code != config.ErrCodeMutationsRequireTraceB {
		t.Fatalf("expected exit 2 MUTATIONS_REQUIRE_TRACE_B, got %+v", resNoB)
	}

	cfgRemote := makeExecConfig(t, "https://staging.example.test", "")
	resUnsafe := Run(context.Background(), Options{
		Config:         cfgRemote,
		Credentials:    staticCreds(),
		AllowMutations: true,
		TraceA:         []trace.Record{makeExecRecord(t, "tenant_a", "/api/docs/1", `{"id":1}`, 1)},
		TraceB:         []trace.Record{makeExecRecord(t, "tenant_b", "/api/docs/2", `{"id":2}`, 1)},
	})
	if resUnsafe.ExitCode != 2 || len(resUnsafe.IntegrityErrors) == 0 || resUnsafe.IntegrityErrors[0].Code != config.ErrCodeMutationsUnsafeTarget {
		t.Fatalf("expected exit 2 MUTATIONS_UNSAFE_TARGET, got %+v", resUnsafe)
	}
}

func TestMutation07_WrappedEnvelopeGetUnwrappedPatchConfirmed(t *testing.T) {
	var mu sync.Mutex
	secretNote := "acme-wrapped-orig"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handlePreflightMe(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/items/10":
			switch r.Method {
			case http.MethodGet:
				if r.Header.Get("Authorization") != "Bearer secret-token-a" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = io.WriteString(w, `{"data":{"id":10,"secret_note":"`+secretNote+`","password":"********"}}`)
			case http.MethodPatch:
				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if _, ok := body["secret_note"]; !ok {
					w.WriteHeader(http.StatusUnprocessableEntity)
					return
				}
				secretNote = body["secret_note"]
				_, _ = io.WriteString(w, `{"data":{"id":10,"secret_note":"`+secretNote+`"}}`)
			}
		case "/api/items/10-secret":
			if r.Method == http.MethodGet {
				if r.Header.Get("Authorization") != "Bearer secret-token-a" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = io.WriteString(w, `{"data":{"id":10,"password":"********"}}`)
				return
			}
			t.Fatalf("masked field inside envelope must still be skipped as UNVERIFIABLE_MUTATION")
		case "/api/items/20":
			_, _ = io.WriteString(w, `{"data":{"id":20,"secret_note":"globex-wrapped"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := makeExecConfig(t, srv.URL, "")
	cfg.Target.WriteCanary = "td-wrapped-mut-canary"
	res := Run(context.Background(), Options{
		Config:         cfg,
		Credentials:    staticCreds(),
		AllowMutations: true,
		Workers:        1,
		TraceA: []trace.Record{
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/items/10?fields=*", 200, "", `{"data":{"id":10,"secret_note":"acme-wrapped-orig","password":"********"}}`, 1),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/items/10", 200, `{"secret_note":"updated"}`, `{"data":{"id":10,"secret_note":"updated"}}`, 2),
			makeMutRecord(t, "tenant_a", http.MethodGet, "/api/items/10-secret", 200, "", `{"data":{"id":10,"password":"********"}}`, 3),
			makeMutRecord(t, "tenant_a", http.MethodPatch, "/api/items/10-secret", 200, `{"password":"newpw"}`, "", 4),
		},
		TraceB: []trace.Record{
			makeMutRecord(t, "tenant_b", http.MethodGet, "/api/items/20?fields=*", 200, "", `{"data":{"id":20,"secret_note":"globex-wrapped"}}`, 1),
			makeMutRecord(t, "tenant_b", http.MethodPatch, "/api/items/20", 200, `{"secret_note":"globex-upd"}`, "", 2),
		},
	})
	if res.ExitCode != 1 || res.Balance.Confirmed != 1 || res.Balance.SkippedUnpaired != 1 {
		t.Fatalf("expected exit 1 with 1 CONFIRMED PATCH and 1 SKIPPED_UNPAIRED masked envelope, got %+v", res)
	}
	var patchFound *oracle.Finding
	for i := range res.Findings {
		if res.Findings[i].Method == http.MethodPatch && res.Findings[i].Status == oracle.StatusConfirmed {
			patchFound = &res.Findings[i]
		}
	}
	if patchFound == nil || patchFound.RuleID != oracle.RuleBOLAMutation || patchFound.Evidence.ConfirmBasis != oracle.BasisCausalWriteC4 ||
		len(patchFound.Evidence.LeakedFields) != 1 || patchFound.Evidence.LeakedFields[0] != "$.data.secret_note" {
		t.Fatalf("expected C4_CAUSAL_WRITE TD005 on $.data.secret_note, got %+v", patchFound)
	}
}
