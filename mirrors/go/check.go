package sequentiaaddress

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// NUMSKey is BIP341's point with no known discrete logarithm: an output whose
// internal key it is has no key path.
const NUMSKey = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"

const (
	maxTreeDepth  = 128
	maxJSONDepth  = 300
	sequenceBits  = uint32(1<<22) | 0xffff
	v1ProgramLeaf = "program"
	v1DataLeaf    = "params"
)

var roles = []string{"pubkey", "asset", "amount", "script_hash", "height", "time", "hash", "feed", "number", "sequence"}

// integerLimit is 2^53: every number in a descriptor is an integer below it,
// the range in which every JSON reader reads the same value.
var integerLimit = new(big.Int).Lsh(big.NewInt(1), 53)

// A file in the descriptor's own directory: letters, digits, _ and -, then .simf.
var sourceName = regexp.MustCompile(`^[A-Za-z0-9_-]+\.simf$`)

// The shape of each version: every field and its type. A key ending in "?"
// is optional. Any other field is refused. A version 2 tree is checked by
// readNode, not by shape.
var (
	paramShape    = map[string]any{"name": "str", "type": "str", "role": "str", "label": "str"}
	witnessShape  = map[string]any{"name": "str", "type": "str", "source": "str"}
	compilerShape = map[string]any{"name": "str", "version": "str"}
	templateV1    = map[string]any{
		"name": "str", "version": "int", "summary": "str", "layout": "str",
		"internal_key": "str", "key_path?": "str",
		"program": map[string]any{
			"source": "str", "source_sha256": "str", "cmr": "str",
			"compiler": compilerShape, "witness": []any{witnessShape},
		},
		"params": []any{paramShape},
		"paths":  []any{map[string]any{"name": "str", "who": "str", "effect": "str"}},
	}
	templateV2 = map[string]any{
		"name": "str", "version": "int", "summary": "str", "internal_key": "str", "key_path?": "str",
		"params": []any{paramShape}, "slots": []any{paramShape},
		"budget": map[string]any{"per_witness_byte": "int", "offset": "int", "max": "int"},
		"tree":   "tree",
		"paths":  []any{map[string]any{"name": "str", "who": "str", "effect": "str", "leaf?": "str"}},
	}
	simplicityLeafShape = map[string]any{
		"source": "str", "source_sha256": "str", "cmr": "str", "compiler": compilerShape,
		"witness": []any{witnessShape}, "max_cost_wu": "int",
	}
)

func descriptorShape(template map[string]any) map[string]any {
	return map[string]any{
		"descriptor": "int", "template": template, "template_hash": "str",
		"chains":    []any{map[string]any{"name": "str", "genesis": "str|null", "bech32_hrp": "str"}},
		"measured?": "any",
	}
}

// at is where in the file a value is: a chain of steps from the root, made
// at no cost per element and written out only for a refusal.
type at struct {
	up  *at
	key string // ".name", or "" for an index
	idx int
}

func atRoot(name string) *at        { return &at{key: name} }
func (p *at) field(name string) *at { return &at{up: p, key: "." + name} }
func (p *at) index(i int) *at       { return &at{up: p, idx: i} }
func (p *at) String() string {
	var parts []string
	for q := p; q != nil; q = q.up {
		if q.key != "" {
			parts = append(parts, q.key)
		} else {
			parts = append(parts, "["+strconv.Itoa(q.idx)+"]")
		}
	}
	var sb strings.Builder
	for i := len(parts) - 1; i >= 0; i-- {
		sb.WriteString(parts[i])
	}
	return sb.String()
}

func isInt(bg *budget, n json.Number) bool {
	s := string(n)
	bg.step(1 + len(s))
	if s == "" || len(s) > 16 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	b, ok := new(big.Int).SetString(s, 10)
	return ok && b.Cmp(integerLimit) < 0
}

// checkNumbers refuses a number that is not an integer in [0, 2^53).
// Recursive over the JSON, whose depth checkNoRepeats has bounded.
func checkNumbers(bg *budget, v any, p *at) error {
	bg.step(1)
	switch x := v.(type) {
	case json.Number:
		if !isInt(bg, x) {
			bg.step(len(x))
			return fmt.Errorf("%s: %s is not an integer in [0, 2^53)", p, x)
		}
	case []any:
		for i, e := range x {
			if err := checkNumbers(bg, e, p.index(i)); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, k := range sortedKeys(bg, x) {
			if err := checkNumbers(bg, x[k], p.field(k)); err != nil {
				return err
			}
		}
	}
	return nil
}

// sortedKeys returns an object's keys in order, charged by their number and
// length.
func sortedKeys(bg *budget, m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		bg.step(1 + len(k))
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func checkShape(bg *budget, v any, shape any, p *at) error {
	bg.step(1)
	switch s := shape.(type) {
	case string:
		switch s {
		case "any", "tree":
			return nil
		case "int":
			if n, ok := v.(json.Number); !ok || !isInt(bg, n) {
				return fmt.Errorf("%s: %s is not an integer in [0, 2^53)", p, brief(bg, v))
			}
		case "str":
			if _, ok := v.(string); !ok {
				return fmt.Errorf("%s is not a string", p)
			}
		case "str|null":
			if _, ok := v.(string); !ok && v != nil {
				return fmt.Errorf("%s is not a string or null", p)
			}
		}
		return nil
	case []any:
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s is not an array", p)
		}
		for i, e := range arr {
			if err := checkShape(bg, e, s[0], p.index(i)); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is not an object", p)
		}
		for _, k := range sortedKeys(bg, obj) {
			if _, ok := s[k]; !ok {
				if _, ok := s[k+"?"]; !ok {
					return fmt.Errorf("%s: unknown field %s", p, k)
				}
			}
		}
		names := make([]string, 0, len(s))
		for k := range s {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, key := range names {
			bg.step(1)
			name := strings.TrimSuffix(key, "?")
			if e, ok := obj[name]; ok {
				if err := checkShape(bg, e, s[key], p.field(name)); err != nil {
					return err
				}
			} else if !strings.HasSuffix(key, "?") {
				return fmt.Errorf("%s: missing field %s", p, name)
			}
		}
		return nil
	}
	return fmt.Errorf("%s: unknown shape", p)
}

// brief writes a scalar for a message, at most 64 characters of it.
func brief(bg *budget, v any) string {
	s := fmt.Sprint(v)
	switch v.(type) {
	case map[string]any, []any:
		s = "a value"
	}
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	bg.step(len(s))
	return s
}

func printable(bg *budget, s string) bool {
	bg.step(1 + len(s))
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func checkASCII(bg *budget, v any, p *at) error {
	bg.step(1)
	switch x := v.(type) {
	case string:
		if !printable(bg, x) {
			return fmt.Errorf("%s: a template is printable ASCII", p)
		}
	case []any:
		for i, e := range x {
			if err := checkASCII(bg, e, p.index(i)); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, k := range sortedKeys(bg, x) {
			if !printable(bg, k) {
				return fmt.Errorf("%s: a template is printable ASCII", p)
			}
			if err := checkASCII(bg, x[k], p.field(k)); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkNoRepeats refuses JSON text in which an object names a field twice,
// since readers differ on which of the two they keep, that nests arrays and
// objects deeper than maxJSONDepth, or that has text after the value. Charged
// by the text's length and a step per token.
func checkNoRepeats(bg *budget, raw []byte) error {
	bg.step(len(raw))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var walk func(depth int) error
	walk = func(depth int) error {
		bg.step(1)
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		if depth+1 > maxJSONDepth {
			return fmt.Errorf("the JSON nests deeper than %d levels", maxJSONDepth)
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				bg.step(1)
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				if seen[k] {
					return fmt.Errorf("field %s appears twice", k)
				}
				seen[k] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

func decodeNumbers(bg *budget, raw []byte) (any, error) {
	bg.step(len(raw))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after the JSON value")
	}
	return v, nil
}

type field struct {
	name, ty, role string
}

type witness struct {
	name, ty, source string
}

type item struct {
	k string // "bytes", "push" or "num"
	b []byte
	p string
}

type node struct {
	kind    string // "branch", "simplicity", "tapscript" or "data"
	a, b    *node
	name    string
	cmr     string
	sha     string
	source  string
	witness []witness
	items   []item
	values  []string
}

type pathEntry struct {
	name    string
	leaf    string
	hasLeaf bool
}

type model struct {
	internalKey string
	keyPath     string
	hasKeyPath  bool
	params      []field
	slots       []field
	tree        *node
	paths       []pathEntry
	byName      map[string]int // index into params, or -1-index into slots
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func fields(bg *budget, v any) []field {
	var out []field
	for _, e := range v.([]any) {
		bg.step(1)
		p := e.(map[string]any)
		out = append(out, field{str(p, "name"), str(p, "type"), str(p, "role")})
	}
	return out
}

func witnesses(bg *budget, v any) []witness {
	var out []witness
	for _, e := range v.([]any) {
		bg.step(1)
		w := e.(map[string]any)
		out = append(out, witness{str(w, "name"), str(w, "type"), str(w, "source")})
	}
	return out
}

// readItems reads a tapscript leaf's items, each charged.
func readItems(bg *budget, body any, p *at) ([]item, error) {
	arr, ok := body.([]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an array", p)
	}
	var items []item
	for i, e := range arr {
		bg.step(1)
		ip := p.index(i)
		switch x := e.(type) {
		case string:
			b, err := unhexAny(bg, x)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", ip, err)
			}
			if len(b) == 0 {
				return nil, fmt.Errorf("%s: empty", ip)
			}
			items = append(items, item{k: "bytes", b: b})
		case map[string]any:
			if len(x) != 1 {
				return nil, fmt.Errorf(`%s: an item is hex, {"push": P} or {"num": P}`, ip)
			}
			for k, pv := range x {
				bg.step(len(k))
				if k != "push" && k != "num" {
					return nil, fmt.Errorf("%s: unknown field %s", ip, k)
				}
				s, ok := pv.(string)
				if !ok {
					return nil, fmt.Errorf("%s.%s is not a string", ip, k)
				}
				bg.step(len(s))
				items = append(items, item{k: k, p: s})
			}
		default:
			return nil, fmt.Errorf(`%s: an item is hex, {"push": P} or {"num": P}`, ip)
		}
	}
	return items, nil
}

func readNode(bg *budget, v any, depth int, p *at) (*node, error) {
	bg.step(1)
	if depth > maxTreeDepth {
		return nil, fmt.Errorf("%s: the tree is deeper than %d", p, maxTreeDepth)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", p)
	}
	if kids, ok := obj["branch"]; ok {
		for _, k := range sortedKeys(bg, obj) {
			if k != "branch" {
				return nil, fmt.Errorf("%s: unknown field %s", p, k)
			}
		}
		arr, ok := kids.([]any)
		bp := p.field("branch")
		if !ok || len(arr) != 2 {
			return nil, fmt.Errorf("%s is not an array of two nodes", bp)
		}
		a, err := readNode(bg, arr[0], depth+1, bp.index(0))
		if err != nil {
			return nil, err
		}
		b, err := readNode(bg, arr[1], depth+1, bp.index(1))
		if err != nil {
			return nil, err
		}
		return &node{kind: "branch", a: a, b: b}, nil
	}
	kinds := []string{"simplicity", "tapscript", "data"}
	for _, k := range sortedKeys(bg, obj) {
		if k != "leaf" && k != "simplicity" && k != "tapscript" && k != "data" {
			return nil, fmt.Errorf("%s: unknown field %s", p, k)
		}
	}
	nameV, ok := obj["leaf"]
	if !ok {
		return nil, fmt.Errorf("%s: missing field leaf", p)
	}
	name, ok := nameV.(string)
	if !ok {
		return nil, fmt.Errorf("%s.leaf is not a string", p)
	}
	bg.step(len(name))
	var present []string
	for _, k := range kinds {
		if _, ok := obj[k]; ok {
			present = append(present, k)
		}
	}
	if len(present) != 1 {
		return nil, fmt.Errorf("%s: a leaf has exactly one of simplicity, tapscript and data", p)
	}
	body := obj[present[0]]
	switch present[0] {
	case "simplicity":
		if err := checkShape(bg, body, simplicityLeafShape, p.field("simplicity")); err != nil {
			return nil, err
		}
		s := body.(map[string]any)
		return &node{kind: "simplicity", name: name, cmr: str(s, "cmr"), sha: str(s, "source_sha256"),
			source: str(s, "source"), witness: witnesses(bg, s["witness"])}, nil
	case "tapscript":
		items, err := readItems(bg, body, p.field("tapscript"))
		if err != nil {
			return nil, err
		}
		return &node{kind: "tapscript", name: name, items: items}, nil
	default:
		arr, ok := body.([]any)
		if !ok {
			return nil, fmt.Errorf("%s.data is not an array of names", p)
		}
		var values []string
		for _, e := range arr {
			bg.step(1)
			s, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("%s.data is not an array of names", p)
			}
			bg.step(len(s))
			values = append(values, s)
		}
		return &node{kind: "data", name: name, values: values}, nil
	}
}

func paths(bg *budget, v any) []pathEntry {
	var out []pathEntry
	for _, e := range v.([]any) {
		bg.step(1)
		p := e.(map[string]any)
		l, has := p["leaf"]
		ls, _ := l.(string)
		out = append(out, pathEntry{name: str(p, "name"), leaf: ls, hasLeaf: has})
	}
	return out
}

// readModel reads the tree a template of either version describes. A
// version 1 template is branch(program, params): its program the leaf
// "program", its parameters in order the data leaf "params", and every path
// but the key path a spend of the program.
func readModel(bg *budget, version int, t map[string]any) (*model, error) {
	kp, has := t["key_path"]
	kps, _ := kp.(string)
	m := &model{internalKey: str(t, "internal_key"), keyPath: kps, hasKeyPath: has, params: fields(bg, t["params"])}
	if version == 1 {
		prog := t["program"].(map[string]any)
		var values []string
		for _, p := range m.params {
			bg.step(1)
			values = append(values, p.name)
		}
		m.tree = &node{kind: "branch",
			a: &node{kind: "simplicity", name: v1ProgramLeaf, cmr: str(prog, "cmr"), sha: str(prog, "source_sha256"),
				source: str(prog, "source"), witness: witnesses(bg, prog["witness"])},
			b: &node{kind: "data", name: v1DataLeaf, values: values}}
		for _, p := range paths(bg, t["paths"]) {
			if !(has && p.name == kps) {
				p.leaf, p.hasLeaf = v1ProgramLeaf, true
			}
			m.paths = append(m.paths, p)
		}
		return m, nil
	}
	m.slots = fields(bg, t["slots"])
	tree, err := readNode(bg, t["tree"], 0, atRoot("template").field("tree"))
	if err != nil {
		return nil, err
	}
	m.tree = tree
	m.paths = paths(bg, t["paths"])
	return m, nil
}

// field finds a parameter or a slot by name, through a map made once.
func (m *model) field(name string) (*field, bool) {
	if m.byName == nil {
		m.byName = map[string]int{}
		for i := len(m.slots) - 1; i >= 0; i-- {
			m.byName[m.slots[i].name] = -1 - i
		}
		for i := len(m.params) - 1; i >= 0; i-- {
			m.byName[m.params[i].name] = i
		}
	}
	i, ok := m.byName[name]
	switch {
	case !ok:
		return nil, false
	case i >= 0:
		return &m.params[i], false
	}
	return &m.slots[-1-i], true
}

type placed struct {
	n     *node
	depth int
}

func leavesOf(bg *budget, n *node, depth int) []placed {
	bg.step(1)
	if n.kind == "branch" {
		return append(leavesOf(bg, n.a, depth+1), leavesOf(bg, n.b, depth+1)...)
	}
	return []placed{{n, depth}}
}

func badName(bg *budget, s string) bool { return s == "" || !printable(bg, s) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// check applies every rule a reader checks without a compiler.
func (m *model) check(bg *budget) error {
	internal, err := unhex(bg, m.internalKey, 32)
	if err != nil {
		return fmt.Errorf("internal_key: %v", err)
	}
	if _, err := liftX(new(big.Int).SetBytes(internal)); err != nil {
		return fmt.Errorf("internal_key: %v", err)
	}
	pathNames := map[string]bool{}
	for _, p := range m.paths {
		bg.step(1 + len(p.name))
		pathNames[p.name] = true
	}
	if m.internalKey == NUMSKey {
		if m.hasKeyPath {
			return errors.New("key_path is declared, but the internal key is the NUMS key")
		}
	} else {
		if !m.hasKeyPath {
			return errors.New("the internal key is not the NUMS key and the template declares no key path")
		}
		if !pathNames[m.keyPath] {
			return fmt.Errorf("key_path %s is not one of the template's paths", m.keyPath)
		}
	}
	seen := map[string]bool{}
	for _, g := range []struct {
		kind  string
		group []field
	}{{"parameter", m.params}, {"slot", m.slots}} {
		for _, p := range g.group {
			bg.step(1)
			if badName(bg, p.name) {
				return fmt.Errorf("%s name %q is empty or not printable", g.kind, p.name)
			}
			if seen[p.name] {
				return fmt.Errorf("%s %s is named twice", g.kind, p.name)
			}
			seen[p.name] = true
			if _, ok := widths[p.ty]; !ok {
				return fmt.Errorf("%s %s: type %s is not allowed", g.kind, p.name, p.ty)
			}
			if !contains(roles, p.role) {
				return fmt.Errorf("%s %s: role %s is not allowed", g.kind, p.name, p.role)
			}
			if p.role == "pubkey" && p.ty != "Pubkey" {
				return fmt.Errorf("%s %s: a pubkey is of type Pubkey", g.kind, p.name)
			}
			if p.role == "sequence" && p.ty != "u32" {
				return fmt.Errorf("%s %s: a sequence is of type u32", g.kind, p.name)
			}
		}
	}
	leafNames, used, spendable := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var spendableOrder []string
	for _, pl := range leavesOf(bg, m.tree, 0) {
		n := pl.n
		bg.step(1)
		if pl.depth > maxTreeDepth {
			return fmt.Errorf("leaf %s is deeper than %d", n.name, maxTreeDepth)
		}
		if badName(bg, n.name) {
			return fmt.Errorf("leaf name %q is empty or not printable", n.name)
		}
		if leafNames[n.name] {
			return fmt.Errorf("leaf %s is named twice", n.name)
		}
		leafNames[n.name] = true
		switch n.kind {
		case "data":
			if len(n.values) == 0 {
				return fmt.Errorf("data leaf %s commits to nothing", n.name)
			}
			for _, v := range n.values {
				bg.step(1)
				if f, _ := m.field(v); f == nil {
					return fmt.Errorf("data leaf %s: %s is no parameter or slot", n.name, v)
				}
				used[v] = true
			}
		case "tapscript":
			spendable[n.name] = true
			spendableOrder = append(spendableOrder, n.name)
			if len(n.items) == 0 {
				return fmt.Errorf("tapscript leaf %s is empty", n.name)
			}
			for _, it := range n.items {
				bg.step(1)
				if it.k == "bytes" {
					continue
				}
				f, isSlot := m.field(it.p)
				if f == nil {
					return fmt.Errorf("tapscript leaf %s: %s is no parameter", n.name, it.p)
				}
				if isSlot {
					return fmt.Errorf("tapscript leaf %s: %s is a slot; a script holds parameters only", n.name, it.p)
				}
				if it.k == "push" && widths[f.ty] < 2 {
					return fmt.Errorf("tapscript leaf %s: push %s is one byte; use num", n.name, it.p)
				}
				if it.k == "num" && widths[f.ty] > 8 {
					return fmt.Errorf("tapscript leaf %s: num %s is wider than 8 bytes", n.name, it.p)
				}
				used[it.p] = true
			}
		default:
			spendable[n.name] = true
			spendableOrder = append(spendableOrder, n.name)
			wnames := map[string]bool{}
			for _, w := range n.witness {
				bg.step(1)
				if badName(bg, w.name) || wnames[w.name] {
					return fmt.Errorf("leaf %s: witness %q is empty, not printable or named twice", n.name, w.name)
				}
				wnames[w.name] = true
				if err := m.checkWitness(n.name, w); err != nil {
					return err
				}
			}
			bg.step(len(n.source))
			if !sourceName.MatchString(n.source) {
				return fmt.Errorf("leaf %s: source %q is not a file name of the form <name>.simf beside the descriptor", n.name, n.source)
			}
			if _, err := unhex(bg, n.cmr, 32); err != nil {
				return fmt.Errorf("leaf %s: cmr: %v", n.name, err)
			}
			if _, err := unhex(bg, n.sha, 32); err != nil {
				return fmt.Errorf("leaf %s: source_sha256: %v", n.name, err)
			}
		}
	}
	for _, p := range append(append([]field{}, m.params...), m.slots...) {
		bg.step(1)
		if !used[p.name] {
			return fmt.Errorf("%s is in no leaf, so it does not change the output", p.name)
		}
	}
	if len(m.paths) == 0 {
		return errors.New("the template has no path")
	}
	pnames, covered := map[string]bool{}, map[string]bool{}
	for _, p := range m.paths {
		bg.step(1)
		if badName(bg, p.name) || pnames[p.name] {
			return fmt.Errorf("path name %q is empty, not printable or used twice", p.name)
		}
		pnames[p.name] = true
		isKey := m.hasKeyPath && m.keyPath == p.name
		if p.hasLeaf && isKey {
			return fmt.Errorf("path %s: the key path spends no leaf", p.name)
		}
		if !p.hasLeaf && !isKey {
			return fmt.Errorf("path %s names no leaf", p.name)
		}
		if p.hasLeaf {
			if !spendable[p.leaf] {
				return fmt.Errorf("path %s: %s is not a Simplicity or tapscript leaf", p.name, p.leaf)
			}
			covered[p.leaf] = true
		}
	}
	var unspent []string
	for _, l := range spendableOrder {
		bg.step(1)
		if !covered[l] {
			unspent = append(unspent, l)
		}
	}
	sort.Strings(unspent)
	if len(unspent) > 0 {
		return fmt.Errorf("leaf %s is spendable and no path describes it", unspent[0])
	}
	return nil
}

func (m *model) checkWitness(leaf string, w witness) error {
	if w.source == "spender" {
		return nil
	}
	for _, g := range []struct {
		prefix, kind string
		slot         bool
	}{{"param:", "parameter", false}, {"slot:", "slot", true}} {
		if name, ok := strings.CutPrefix(w.source, g.prefix); ok {
			if p, isSlot := m.field(name); p != nil && isSlot == g.slot {
				if p.ty != w.ty {
					return fmt.Errorf("leaf %s: witness %s: type %s is not the %s's %s", leaf, w.name, w.ty, g.kind, p.ty)
				}
				return nil
			}
			return fmt.Errorf("leaf %s: witness %s: %s is no %s", leaf, w.name, name, g.kind)
		}
	}
	if name, ok := strings.CutPrefix(w.source, "signature:sig_all_hash:"); ok {
		if p, isSlot := m.field(name); p != nil && !isSlot {
			if p.ty != "Pubkey" || w.ty != "Signature" {
				return fmt.Errorf("leaf %s: witness %s: a signature is of type Signature, by a Pubkey parameter", leaf, w.name)
			}
			return nil
		}
		return fmt.Errorf("leaf %s: witness %s: %s is no parameter", leaf, w.name, name)
	}
	return fmt.Errorf("leaf %s: witness %s: source %s is not one the specification lists", leaf, w.name, w.source)
}

// value reads a parameter's or slot's value: lowercase hex of exactly its
// type's width, which its role does not rule out.
func (m *model) value(bg *budget, values map[string]string, name string) ([]byte, error) {
	f, _ := m.field(name)
	b, err := unhex(bg, values[name], widths[f.ty])
	if err != nil {
		return nil, fmt.Errorf("%s: %v", name, err)
	}
	switch f.role {
	case "pubkey":
		if _, err := liftX(new(big.Int).SetBytes(b)); err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
	case "sequence":
		v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		if v&^sequenceBits != 0 {
			return nil, fmt.Errorf("%s: sequence %#08x sets a bit outside the type flag and the 16-bit lock", name, v)
		}
	}
	return b, nil
}

// ParseDescriptor reads a descriptor file of version 1, 2 or 3, refusing an
// object that names a field twice, a field its version does not list, a
// number other than an integer in [0, 2^53), text in the template that is not
// printable ASCII, a template hash that does not match, and a tree,
// parameter, slot or path that breaks a rule of the specification. One
// reading: the text, its parse and every check.
func ParseDescriptor(raw []byte) (d Descriptor, err error) {
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	return parseDescriptor(bg, raw)
}

func parseDescriptor(bg *budget, raw []byte) (Descriptor, error) {
	var d Descriptor
	if len(raw) > MaxFileBytes {
		return d, fmt.Errorf("the file is %d bytes, more than the limit of %d", len(raw), MaxFileBytes)
	}
	if err := checkNoRepeats(bg, raw); err != nil {
		return d, err
	}
	v, err := decodeNumbers(bg, raw)
	if err != nil {
		return d, err
	}
	top, ok := v.(map[string]any)
	if ok && top["descriptor"] == json.Number("3") && len(raw) > MaxFileBytesV3 {
		return d, fmt.Errorf("the file is %d bytes, more than the limit of %d", len(raw), MaxFileBytesV3)
	}
	if err := checkNumbers(bg, v, atRoot("descriptor")); err != nil {
		return d, err
	}
	if !ok {
		return d, errors.New("descriptor is not an object")
	}
	n, _ := top["descriptor"].(json.Number)
	var shape map[string]any
	switch n {
	case "1":
		shape, d.Version = templateV1, 1
	case "2":
		shape, d.Version = templateV2, 2
	case "3":
		return parseV3(bg, raw, top)
	default:
		return d, fmt.Errorf("descriptor version %s is not 1, 2 or 3", brief(bg, top["descriptor"]))
	}
	if err := checkShape(bg, v, descriptorShape(shape), atRoot("descriptor")); err != nil {
		return d, err
	}
	t := top["template"].(map[string]any)
	if err := checkASCII(bg, t, atRoot("template")); err != nil {
		return d, err
	}
	if d.Version == 1 && t["layout"] != "fixed-root" {
		return d, fmt.Errorf("layout %s is not fixed-root", brief(bg, t["layout"]))
	}
	h, tmpl, err := templateHashOf(bg, raw)
	if err != nil {
		return d, err
	}
	if h != top["template_hash"] {
		return d, errors.New("template_hash does not match the template")
	}
	chains, err := readChains(bg, top)
	if err != nil {
		return d, err
	}
	d.Chains = chains
	m, err := readModel(bg, d.Version, t)
	if err != nil {
		return d, err
	}
	if err := m.check(bg); err != nil {
		return d, err
	}
	d.Template, d.TemplateHash, d.model, d.template = tmpl, h, m, t
	return d, nil
}

// templateHashOf is the template's hash and its raw text, charged by the
// file's length for each pass over it.
func templateHashOf(bg *budget, raw []byte) (string, json.RawMessage, error) {
	bg.step(3 * len(raw))
	var parts struct {
		Template json.RawMessage `json:"template"`
	}
	if err := json.Unmarshal(raw, &parts); err != nil {
		return "", nil, err
	}
	h, err := TemplateHash(parts.Template)
	return h, parts.Template, err
}

func readChains(bg *budget, top map[string]any) ([]Chain, error) {
	var out []Chain
	for _, c := range top["chains"].([]any) {
		bg.step(1)
		cm := c.(map[string]any)
		if g, ok := cm["genesis"].(string); ok {
			if _, err := unhex(bg, g, 32); err != nil {
				return nil, fmt.Errorf("chain %s: genesis: %v", str(cm, "name"), err)
			}
		}
		out = append(out, Chain{Name: str(cm, "name"), Bech32HRP: str(cm, "bech32_hrp")})
	}
	return out, nil
}

// unhexAny reads lowercase hex of any even length, charged by its length.
func unhexAny(bg *budget, s string) ([]byte, error) {
	bg.step(len(s))
	if len(s)%2 != 0 {
		return nil, errors.New("not lowercase hex")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, errors.New("not lowercase hex")
		}
	}
	return hex.DecodeString(s)
}

// unhex reads lowercase hex of exactly width bytes: its characters checked,
// then its width, and only then decoded.
func unhex(bg *budget, s string, width int) ([]byte, error) {
	bg.step(len(s))
	if len(s)%2 != 0 {
		return nil, errors.New("not lowercase hex")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, errors.New("not lowercase hex")
		}
	}
	if len(s)/2 != width {
		return nil, fmt.Errorf("%d bytes where %d are needed", len(s)/2, width)
	}
	return hex.DecodeString(s)
}
