package services

import "testing"

// TestA4OperationRequestHash: the request a key stands for is method, path
// with query and body; JSON key order and whitespace do not change it, any
// other difference does.
func TestA4OperationRequestHash(t *testing.T) {
	h := OperationRequestHash("POST", "/api/iga/v1/x/1", []byte(`{"a":1,"b":[1,2]}`))
	if h != OperationRequestHash("POST", "/api/iga/v1/x/1", []byte(" {\"b\": [1, 2],\n \"a\": 1} ")) {
		t.Fatal("canonical JSON must hash the same")
	}
	for name, other := range map[string]string{
		"body":   OperationRequestHash("POST", "/api/iga/v1/x/1", []byte(`{"a":2,"b":[1,2]}`)),
		"path":   OperationRequestHash("POST", "/api/iga/v1/x/2", []byte(`{"a":1,"b":[1,2]}`)),
		"query":  OperationRequestHash("POST", "/api/iga/v1/x/1?y=1", []byte(`{"a":1,"b":[1,2]}`)),
		"method": OperationRequestHash("PUT", "/api/iga/v1/x/1", []byte(`{"a":1,"b":[1,2]}`)),
		"large":  OperationRequestHash("POST", "/api/iga/v1/x/1", []byte(`{"a":1.0,"b":[1,2]}`)),
	} {
		if other == h {
			t.Errorf("a different %s hashed the same", name)
		}
	}
	if OperationRequestHash("POST", "/p", nil) != OperationRequestHash("POST", "/p", []byte("  ")) {
		t.Error("an empty body and whitespace are the same request")
	}
	if OperationRequestHash("POST", "/p", []byte("not json")) == OperationRequestHash("POST", "/p", []byte("not  json")) {
		t.Error("a non-JSON body is hashed as bytes")
	}
}

// TestA4OperationKeptStatus pins DECISION A4-4.
func TestA4OperationKeptStatus(t *testing.T) {
	for _, s := range []int{200, 201, 202, 204, 400, 404, 409, 410, 412, 422} {
		if !OperationKeptStatus(s) {
			t.Errorf("%d must be kept", s)
		}
	}
	for _, s := range []int{401, 403, 408, 425, 429, 500, 502, 503, 504} {
		if OperationKeptStatus(s) {
			t.Errorf("%d must not be kept", s)
		}
	}
}

func TestA4ValidOperationKey(t *testing.T) {
	for _, k := range []string{"a", "550e8400-e29b-41d4-a716-446655440000", "x:y_z.1~"} {
		if !ValidOperationKey(k) {
			t.Errorf("%q must be valid", k)
		}
	}
	long := make([]byte, 256)
	for i := range long {
		long[i] = 'a'
	}
	for _, k := range []string{"", "has space", "tab\t", "é", string(long)} {
		if ValidOperationKey(k) {
			t.Errorf("%q must be invalid", k)
		}
	}
}

// TestL3OperationOutcomeOf pins DECISIONS A4-4 and L3-1: only a refusal
// written before any external write is re-runnable; a 5xx, a panic, 408, the
// server's deadline and a refusal after an external write are
// outcome_unknown and never run again.
func TestL3OperationOutcomeOf(t *testing.T) {
	cases := []struct {
		end    OperationEnd
		state  string
		reason string
	}{
		{OperationEnd{Status: 200}, OperationCompleted, ""},
		{OperationEnd{Status: 202, ExternalWrite: true}, OperationCompleted, ""},
		{OperationEnd{Status: 409}, OperationCompleted, ""},
		{OperationEnd{Status: 401}, OperationFailed, ""},
		{OperationEnd{Status: 403}, OperationFailed, ""},
		{OperationEnd{Status: 425}, OperationFailed, ""},
		{OperationEnd{Status: 429}, OperationFailed, ""},
		{OperationEnd{Status: 403, ExternalWrite: true}, OperationOutcomeUnknown, OutcomeReasonAfterWrite},
		{OperationEnd{Status: 429, ExternalWrite: true}, OperationOutcomeUnknown, OutcomeReasonAfterWrite},
		{OperationEnd{Status: 500}, OperationOutcomeUnknown, OutcomeReasonServerError},
		{OperationEnd{Status: 502}, OperationOutcomeUnknown, OutcomeReasonServerError},
		{OperationEnd{Status: 503}, OperationOutcomeUnknown, OutcomeReasonServerError},
		{OperationEnd{Status: 408}, OperationOutcomeUnknown, OutcomeReasonTimeout},
		{OperationEnd{Status: 200, Expired: true}, OperationOutcomeUnknown, OutcomeReasonTimeout},
		{OperationEnd{Status: 403, Expired: true}, OperationOutcomeUnknown, OutcomeReasonTimeout},
		{OperationEnd{Status: 500, Panicked: true}, OperationOutcomeUnknown, OutcomeReasonPanic},
	}
	for _, c := range cases {
		st, why := OperationOutcomeOf(c.end)
		if st != c.state || why != c.reason {
			t.Errorf("%+v: got %s/%s, want %s/%s", c.end, st, why, c.state, c.reason)
		}
	}
}
