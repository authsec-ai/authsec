package agentruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Canonical JSON (SecOps N2, PR #114 review §2): the byte form an evidence
// record is hashed in and exported in, defined independently of Go's
// encoder so anyone can re-hash a stored or exported record. Postgres jsonb
// reorders object keys (by length, then bytes) and drops insignificant
// whitespace, so a body read back from jsonb is re-canonicalised before
// hashing; a canonical body re-canonicalises to itself.
//
// The form:
//   - no whitespace between tokens;
//   - object members sorted by key, comparing the keys' UTF-8 bytes; a
//     duplicate key is refused;
//   - strings: '"' and '\' escaped as \" and \\; U+0008, U+0009, U+000A,
//     U+000C, U+000D as \b \t \n \f \r; every other code point below U+0020
//     as \u00xx (lower-case hex); every other code point as its UTF-8 bytes,
//     unescaped (including '<', '>', '&', U+2028, U+2029); invalid UTF-8 is
//     refused;
//   - numbers as written in the input (an evidence record holds only
//     integers, which Go and jsonb both write in plain decimal);
//   - true, false, null.

// CanonicalJSON re-encodes one JSON value in the canonical form.
func CanonicalJSON(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("canonical json: invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var buf bytes.Buffer
	if err := canonicalValue(dec, &buf); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("canonical json: more than one value")
	}
	return buf.Bytes(), nil
}

func canonicalValue(dec *json.Decoder, buf *bytes.Buffer) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			type member struct {
				key string
				val []byte
			}
			var ms []member
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, ok := kt.(string)
				if !ok {
					return fmt.Errorf("canonical json: object key %v", kt)
				}
				if seen[k] {
					return fmt.Errorf("canonical json: duplicate key %q", k)
				}
				seen[k] = true
				var vb bytes.Buffer
				if err := canonicalValue(dec, &vb); err != nil {
					return err
				}
				ms = append(ms, member{k, vb.Bytes()})
			}
			if _, err := dec.Token(); err != nil { // '}'
				return err
			}
			sort.Slice(ms, func(i, j int) bool { return ms[i].key < ms[j].key })
			buf.WriteByte('{')
			for i, m := range ms {
				if i > 0 {
					buf.WriteByte(',')
				}
				canonicalString(buf, m.key)
				buf.WriteByte(':')
				buf.Write(m.val)
			}
			buf.WriteByte('}')
		case '[':
			buf.WriteByte('[')
			for i := 0; dec.More(); i++ {
				if i > 0 {
					buf.WriteByte(',')
				}
				if err := canonicalValue(dec, buf); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil { // ']'
				return err
			}
			buf.WriteByte(']')
		default:
			return fmt.Errorf("canonical json: unexpected %v", t)
		}
	case string:
		canonicalString(buf, t)
	case json.Number:
		buf.WriteString(t.String())
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case nil:
		buf.WriteString("null")
	default:
		return fmt.Errorf("canonical json: unexpected token %T", tok)
	}
	return nil
}

const canonicalHex = "0123456789abcdef"

func canonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			buf.WriteString(`\"`)
		case c == '\\':
			buf.WriteString(`\\`)
		case c == '\b':
			buf.WriteString(`\b`)
		case c == '\t':
			buf.WriteString(`\t`)
		case c == '\n':
			buf.WriteString(`\n`)
		case c == '\f':
			buf.WriteString(`\f`)
		case c == '\r':
			buf.WriteString(`\r`)
		case c < 0x20:
			buf.WriteString(`\u00`)
			buf.WriteByte(canonicalHex[c>>4])
			buf.WriteByte(canonicalHex[c&0xf])
		default:
			buf.WriteByte(c)
		}
	}
	buf.WriteByte('"')
}

// Hash algorithms of the evidence records by record_version, as exports
// name them.
const (
	// HashCanonicalJSON (record_version 3): sha256 over the record's
	// canonical JSON; re-hash any copy of the body after CanonicalJSON.
	HashCanonicalJSON = "sha256/canonical-json"
	// HashGoStructJSON (record_version 2): sha256 over the record as Go's
	// encoding/json wrote the v2 struct (field order, HTML-escaped); only
	// re-computable by decoding the body into that struct.
	HashGoStructJSON = "sha256/go-struct-json-v2"
	// HashRawRecord (record_version 1): sha256 over the raw provider record,
	// which AuthSec does not keep; not re-computable from the body.
	HashRawRecord = "sha256/raw-record-v1"
)

// RecordHashAlgorithm names the hash algorithm of a record_version.
func RecordHashAlgorithm(version int) string {
	switch version {
	case EvidenceRecordVersion:
		return HashCanonicalJSON
	case 2:
		return HashGoStructJSON
	}
	return HashRawRecord
}

// VerifyRecordHashVersion reports whether body (as stored or exported, in any
// key order) hashes to hash under version's algorithm. Version 1 rows cannot
// be verified from their body.
func VerifyRecordHashVersion(version int, body []byte, hash string) bool {
	hash = strings.ToLower(hash)
	switch version {
	case EvidenceRecordVersion:
		c, err := CanonicalJSON(body)
		return err == nil && RawHash(c) == hash
	case 2:
		var r EvidenceRecord
		if err := json.Unmarshal(body, &r); err != nil || r.V != 2 {
			return false
		}
		b, err := json.Marshal(r)
		return err == nil && RawHash(b) == hash
	}
	return false
}
