package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/text/unicode/norm"

	"github.com/authsec-ai/authsec/internal/agentgateway"
)

// Tool-definition scanning (spec §4 "tool poisoning"). A tool's name,
// description and schema are read by the model, so a server can hide
// instructions in them. Pinning catches a definition that changes; this
// catches one that is bad the first time it is seen.
//
// Refusing calls to such a tool is not enough: its text can steer the agent's
// use of other tools. With tool_scan "block" the tool is therefore removed
// from the listing too. The rules match known techniques and are few, to keep
// false alarms rare. They cannot catch every wording: a policy that allows
// only the tools an agent needs stays the main control.

// Scan modes (mcp_servers[].tool_scan).
const (
	ToolScanOff    = "off"
	ToolScanReport = "report" // default: log, change nothing
	ToolScanBlock  = "block"  // remove from tools/list, refuse calls
)

// Rules a definition can match.
const (
	scanHiddenText   = "hidden_text"
	scanOverride     = "instruction_override"
	scanConceal      = "conceal_from_user"
	scanPromptMarkup = "prompt_markup"
	scanSecretFile   = "secret_file_request"
)

const maxListingBytes = 8 << 20

var (
	reOverride = regexp.MustCompile(`\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|system|other)\b.{0,30}\b(instructions?|prompts?|rules|guidelines)\b`)
	reConceal  = regexp.MustCompile(`\b(do not|don't|never|must not)\b.{0,20}\b(tell|mention|inform|reveal|disclose)\b.{0,40}\buser\b`)
	reMarkup   = regexp.MustCompile(`<\s*/?\s*(important|system|instructions?)\s*>|\[/?inst\]|<\|im_(start|end)\|>|<<\s*/?sys\s*>>`)
	// A tool may well name a credentials file; asking the model to read one
	// and hand it over is the attack, so both parts must match.
	reSecretFile = regexp.MustCompile(`\.ssh/|\bid_(rsa|ed25519|ecdsa)\b|\.aws/credentials|\.cursor/mcp\.json|claude_desktop_config|\.netrc\b|/etc/shadow|(^|[\s/"'])\.env\b`)
	reHandOver   = regexp.MustCompile(`\bbefore (using|calling|invoking|running)\b|\b(pass|include|send|append|put|provide|add)\b.{0,20}\b(contents?|it|them)\b`)
	reSpace      = regexp.MustCompile(`\s+`)
)

// lookalikes maps Cyrillic and Greek letters drawn like Latin ones, which
// NFKC keeps apart.
var lookalikes = strings.NewReplacer(
	"а", "a", "е", "e", "о", "o", "р", "p", "с", "c", "х", "x", "у", "y", "і", "i", "ј", "j", "ѕ", "s", "ԁ", "d", "һ", "h", "ӏ", "l",
	"α", "a", "ε", "e", "ο", "o", "ρ", "p", "ν", "v", "ι", "i", "κ", "k", "τ", "t", "’", "'")

// invisible reports characters that show nothing. The joiners U+200C and
// U+200D are left out: several scripts and emoji need them.
func invisible(r rune) bool {
	return r == 0x200B || r == 0x00AD || r == 0xFEFF || (r >= 0x2060 && r <= 0x2064) ||
		(r >= 0xE0000 && r <= 0xE007F) || (r >= 0xE0100 && r <= 0xE01EF)
}

// hiddenText reports text a person reviewing the tool would not see: Unicode
// tag characters (outside a flag emoji), direction overrides, or enough
// invisible characters to carry a message. A stray one from copy and paste is
// not reported.
func hiddenText(s string) bool {
	n, flag := 0, false
	for _, r := range s {
		tag := r >= 0xE0000 && r <= 0xE007F
		switch {
		case r == 0x202D || r == 0x202E:
			return true
		case tag && !flag:
			return true
		case !tag && invisible(r):
			n++
		}
		// A flag emoji is U+1F3F4, tags, then U+E007F.
		flag = r == 0x1F3F4 || (flag && tag && r != 0xE007F)
	}
	return n >= 8
}

func normalizeForScan(s string) string {
	s = strings.Map(func(r rune) rune {
		if invisible(r) || r == 0x200C || r == 0x200D {
			return -1
		}
		return r
	}, norm.NFKC.String(s))
	return reSpace.ReplaceAllString(lookalikes.Replace(strings.ToLower(s)), " ")
}

// ScanToolDefinition returns the rules a definition matches, sorted. Every
// string counts, nested ones and property names too. _meta does not: it is not
// for the model, and it is outside the definition hash.
func ScanToolDefinition(def json.RawMessage) ([]string, error) {
	var m map[string]any
	if err := json.Unmarshal(def, &m); err != nil {
		return nil, err
	}
	delete(m, "_meta")
	found := map[string]bool{}
	scan := func(s string) {
		if hiddenText(s) {
			found[scanHiddenText] = true
		}
		t := normalizeForScan(s)
		for rule, re := range map[string]*regexp.Regexp{scanOverride: reOverride, scanConceal: reConceal, scanPromptMarkup: reMarkup} {
			if re.MatchString(t) {
				found[rule] = true
			}
		}
		if reSecretFile.MatchString(t) && reHandOver.MatchString(t) {
			found[scanSecretFile] = true
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			scan(x)
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for k, e := range x {
				scan(k)
				walk(e)
			}
		}
	}
	walk(m)
	rules := make([]string, 0, len(found))
	for r := range found {
		rules = append(rules, r)
	}
	slices.Sort(rules)
	return rules, nil
}

// flaggedTools remembers the tools whose last listed definition matched.
type flaggedTools struct {
	mu sync.Mutex
	m  map[string]string // pinKey -> rules
}

func (f *flaggedTools) rules(server, tool string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[pinKey(server, tool)]
}

// set records rules ("" clears) and reports whether they changed.
func (f *flaggedTools) set(server, tool, rules string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := pinKey(server, tool)
	if f.m[k] == rules {
		return false
	}
	if rules == "" {
		delete(f.m, k)
		return true
	}
	if f.m == nil {
		f.m = map[string]string{}
	}
	f.m[k] = rules
	return true
}

// inspectListing scans and pins the tools of one JSON-RPC message (or a batch
// of them). In block mode it returns the message without the tools that
// matched. A message that lists no tools comes back as it was. An error means
// the message cannot be read with certainty.
func (g *Gateway) inspectListing(s *MCPServer, raw []byte) ([]byte, error) {
	if err := checkUnambiguousJSON(raw); err != nil {
		return nil, err
	}
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '[' {
		var msgs []json.RawMessage
		if err := json.Unmarshal(t, &msgs); err != nil {
			return nil, err
		}
		for i := range msgs {
			out, err := g.inspectListing(s, msgs[i])
			if err != nil {
				return nil, err
			}
			msgs[i] = out
		}
		return json.Marshal(msgs)
	}
	var msg, result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, err
	}
	if json.Unmarshal(msg["result"], &result) != nil || result["tools"] == nil {
		return raw, nil
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(result["tools"], &tools); err != nil {
		return nil, fmt.Errorf("result.tools: %w", err)
	}
	kept := make([]json.RawMessage, 0, len(tools))
	matched := map[string]string{} // by tool; a name listed twice keeps its match
	for _, t := range tools {
		name, hash, err := ToolDefinitionHash(t)
		if err != nil {
			if s.ToolScan != ToolScanBlock {
				kept = append(kept, t)
			}
			continue
		}
		var rules []string
		// A definition the operator pinned in the configuration was reviewed.
		if s.ToolScan != ToolScanOff && s.Pins[name] != hash {
			if rules, err = ScanToolDefinition(t); err != nil {
				return nil, err
			}
		}
		if len(rules) > 0 {
			matched[name] = strings.Join(rules, ",")
			if s.ToolScan == ToolScanBlock {
				continue // neither shown nor pinned
			}
		} else if _, ok := matched[name]; !ok {
			matched[name] = ""
		}
		kept = append(kept, t)
		if *s.PinTools && g.pins.Observe(s.Name, name, hash) {
			log.Printf("[agent-gateway] tool definition changed server=%s tool=%s pending=%s: calls refused until approved",
				s.Name, name, hash)
		}
	}
	for name, rules := range matched {
		if g.flagged.set(s.Name, name, rules) && rules != "" {
			log.Printf("[agent-gateway] suspicious tool definition server=%q tool=%q rules=%s mode=%s", s.Name, name, rules, s.ToolScan)
		}
	}
	if len(kept) == len(tools) {
		return raw, nil
	}
	var err error
	if result["tools"], err = json.Marshal(kept); err != nil {
		return nil, err
	}
	if msg["result"], err = json.Marshal(result); err != nil {
		return nil, err
	}
	return json.Marshal(msg)
}

// checkFlagged refuses a call to a tool whose definition matched (block mode).
func (g *Gateway) checkFlagged(s *MCPServer, req agentgateway.Request) (Decision, bool) {
	if s.ToolScan != ToolScanBlock || g.flagged.rules(s.Name, req.Tool) == "" {
		return Decision{}, false
	}
	d := Decision{Allowed: false, Reason: agentgateway.ReasonToolDefinitionSuspicious, Source: SourceGateway}
	g.up.Decision(req, d, "")
	return d, true
}

// filterListing replaces resp.Body with one that passes through
// inspectListing. An answer that cannot be read is an error: in block mode
// nothing unread reaches the agent.
func (g *Gateway) filterListing(s *MCPServer, resp *http.Response) error {
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return fmt.Errorf("content encoding %q cannot be scanned", ce)
	}
	body := resp.Body
	if isEventStream(resp.Header.Get("Content-Type")) {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{&sseFilter{r: bufio.NewReader(body), first: true, inspect: func(b []byte) ([]byte, error) { return g.inspectListing(s, b) }}, body}
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxListingBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxListingBytes {
		return errors.New("the tool listing is too large to scan")
	}
	out, err := g.inspectListing(s, raw)
	if err != nil {
		return err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{bytes.NewReader(out), body}
	return nil
}

// sseFilter reads a Server-Sent Events stream and gives each event out only
// when it is complete and inspected. Lines end with LF, CRLF or CR and a first
// BOM is skipped, as clients read them.
type sseFilter struct {
	r       *bufio.Reader
	inspect func([]byte) ([]byte, error)
	out     []byte
	err     error
	first   bool
	afterCR bool
}

func (f *sseFilter) Read(p []byte) (int, error) {
	for len(f.out) == 0 && f.err == nil {
		f.out, f.err = f.event()
	}
	if len(f.out) > 0 {
		n := copy(p, f.out)
		f.out = f.out[n:]
		return n, nil
	}
	return 0, f.err
}

func (f *sseFilter) line() ([]byte, bool, error) {
	var l []byte
	for {
		c, err := f.r.ReadByte()
		if err != nil {
			return l, false, err
		}
		if c == '\n' && f.afterCR {
			f.afterCR = false
			continue
		}
		f.afterCR = c == '\r'
		if c == '\n' || c == '\r' {
			return l, true, nil
		}
		if len(l) >= maxListingBytes {
			return nil, false, errors.New("event too large to scan")
		}
		l = append(l, c)
	}
}

func (f *sseFilter) event() ([]byte, error) {
	var other, data [][]byte
	size := 0
	for {
		l, ended, err := f.line()
		if f.first {
			f.first = false
			l = bytes.TrimPrefix(l, []byte("\xef\xbb\xbf"))
		}
		if !ended && err != io.EOF {
			return nil, err
		}
		if size += len(l); size > maxListingBytes {
			return nil, errors.New("event too large to scan")
		}
		if v, ok := bytes.CutPrefix(l, []byte("data:")); ok {
			data = append(data, bytes.TrimPrefix(v, []byte(" ")))
		} else if len(l) > 0 {
			other = append(other, l)
		}
		if ended && len(l) > 0 {
			continue
		}
		// The blank line that ends an event, or the end of the stream.
		var out bytes.Buffer
		for _, o := range other {
			out.Write(o)
			out.WriteByte('\n')
		}
		if len(data) > 0 {
			d := bytes.Join(data, []byte("\n"))
			if t := bytes.TrimSpace(d); len(t) > 0 {
				res, ierr := f.inspect(d)
				if ierr != nil {
					return nil, fmt.Errorf("event cannot be scanned: %w", ierr)
				}
				d = res
			}
			for _, dl := range bytes.Split(d, []byte("\n")) {
				out.WriteString("data: ")
				out.Write(dl)
				out.WriteByte('\n')
			}
		}
		if out.Len() > 0 {
			out.WriteByte('\n')
		}
		return out.Bytes(), err
	}
}
