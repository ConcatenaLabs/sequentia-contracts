package sequentiaaddress

// Descriptor version 3: a template carries each Simplicity program compiled.
// The reader decodes it (simplicity.go, written from the node's C library) and
// checks its root, the types of its witness nodes and its cost bound, and the
// rules on names, paths, signers, tapscript stacks and continues.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	MaxFileBytes    = 512 * 1024
	maxProgramBytes = 256 * 1024
	maxWitnesses    = 64
	maxArray        = 1024
	maxTapscript    = 80
	maxAnnex        = 100000
	oneKeyRoot      = "c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa"
)

// Forms are the readable forms of a leaf.
var Forms = []string{"key-alone-tapscript", "key-alone-simplicity", "lock-time-then-key", "relative-lock-then-key"}

// ---------------------------------------------------------------------------
// Types.

// Ty is a witness type of the grammar.
type Ty struct {
	K     string // "word", "bool", "Pubkey", "Signature", "tuple", "either", "option", "array"
	N     int    // word bits, or array length
	A, B  *Ty
	Items []*Ty
}

var typeWords = []struct {
	lit string
	n   int
}{{"u256", 256}, {"u128", 128}, {"u64", 64}, {"u32", 32}, {"u16", 16}, {"u8", 8}, {"u4", 4}, {"u2", 2}, {"u1", 1}}

// ParseType reads a witness type; no whitespace anywhere.
func ParseType(s string) (t *Ty, err error) {
	b := &budget{}
	defer b.finish()
	defer guard(&err)
	return parseTypeB(b, s)
}

// parseTypeB parses a type within a reading: each node a step, and each
// nested part a level on the gauge (64 at most).
func parseTypeB(b *budget, s string) (*Ty, error) {
	pos := 0
	bad := fmt.Errorf("type %q is not in the grammar", s)
	eat := func(lit string) bool {
		if strings.HasPrefix(s[pos:], lit) {
			pos += len(lit)
			return true
		}
		return false
	}
	var ty func(depth int) (*Ty, error)
	ty = func(depth int) (*Ty, error) {
		b.step(1)
		b.enter("written")
		defer b.leave("written")
		if depth > maxTypeLevels && limitOn("levels") {
			return nil, fmt.Errorf("type %q has more than %d levels, over the limit of %d", s, maxTypeLevels, maxTypeLevels)
		}
		for _, w := range typeWords {
			if eat(w.lit) {
				return &Ty{K: "word", N: w.n}, nil
			}
		}
		for _, lit := range []string{"bool", "Pubkey", "Signature"} {
			if eat(lit) {
				return &Ty{K: lit}, nil
			}
		}
		if eat("Either<") {
			a, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if !eat(",") {
				return nil, bad
			}
			b, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if !eat(">") {
				return nil, bad
			}
			return &Ty{K: "either", A: a, B: b}, nil
		}
		if eat("Option<") {
			a, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if !eat(">") {
				return nil, bad
			}
			return &Ty{K: "option", A: a}, nil
		}
		if eat("[") {
			a, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if !eat(";") {
				return nil, bad
			}
			start := pos
			for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' {
				pos++
			}
			digits := s[start:pos]
			if digits == "" || digits[0] == '0' || len(digits) > 4 {
				return nil, bad
			}
			n, _ := strconv.Atoi(digits)
			if n > maxArray || !eat("]") {
				return nil, bad
			}
			return &Ty{K: "array", A: a, N: n}, nil
		}
		if eat("(") {
			if eat(")") {
				return &Ty{K: "tuple"}, nil
			}
			first, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if eat(",)") {
				return &Ty{K: "tuple", Items: []*Ty{first}}, nil
			}
			items := []*Ty{first}
			for eat(",") {
				x, err := ty(depth + 1)
				if err != nil {
					return nil, err
				}
				items = append(items, x)
			}
			if len(items) < 2 || !eat(")") {
				return nil, bad
			}
			return &Ty{K: "tuple", Items: items}, nil
		}
		return nil, bad
	}
	t, err := ty(1)
	if err != nil {
		return nil, err
	}
	if pos != len(s) {
		return nil, bad
	}
	if leafCountB(b, t) > maxTypeLeaves && limitOn("leaves") {
		return nil, fmt.Errorf("type %q has more than %d leaves, over the limit of %d", s, maxTypeLeaves, maxTypeLeaves)
	}
	return t, nil
}

// maxTypeLeaves is the most leaves a written type may have.
const maxTypeLeaves = 65536

// maxTypeLevels is the most levels a written type may have: a type with no
// brackets is level 1, any other one more than its deepest part.
const maxTypeLevels = 64

// leafCount is a type's leaf count: 1 for a word, bool, Pubkey, Signature
// and (); the sum of its elements' for a tuple of two or more; one more than
// its element's for the one-element tuple (T,); n times its element's for
// [T; n]; both arms' for Either; one more than its arm's for Option. Every
// wrapper costs a leaf, so nesting cannot multiply a reading's work without
// multiplying the count. The count stops at one past maxTypeLeaves.
func leafCount(t *Ty) int { return leafCountB(nil, t) }

func leafCountB(b *budget, t *Ty) int {
	b.step(1)
	b.enter("written")
	defer b.leave("written")
	leafCount := func(t *Ty) int { return leafCountB(b, t) }
	over := maxTypeLeaves + 1
	if !limitOn("leaves") {
		over = 1 << 62
	}
	switch t.K {
	case "tuple":
		if len(t.Items) == 0 {
			return 1
		}
		if len(t.Items) == 1 {
			return min(1+leafCount(t.Items[0]), over)
		}
		n := 0
		for _, x := range t.Items {
			n = min(n+leafCount(x), over)
		}
		return n
	case "either":
		return min(leafCount(t.A)+leafCount(t.B), over)
	case "option":
		return min(1+leafCount(t.A), over)
	case "array":
		return min(leafCount(t.A)*t.N, over)
	}
	return 1
}

// String writes the type in the grammar.
func (t *Ty) String() string {
	switch t.K {
	case "word":
		return fmt.Sprintf("u%d", t.N)
	case "bool", "Pubkey", "Signature":
		return t.K
	case "tuple":
		switch len(t.Items) {
		case 0:
			return "()"
		case 1:
			return "(" + t.Items[0].String() + ",)"
		}
		parts := make([]string, len(t.Items))
		for i, x := range t.Items {
			parts[i] = x.String()
		}
		return "(" + strings.Join(parts, ",") + ")"
	case "either":
		return "Either<" + t.A.String() + "," + t.B.String() + ">"
	case "option":
		return "Option<" + t.A.String() + ">"
	}
	return fmt.Sprintf("[%s;%d]", t.A.String(), t.N)
}

func fold(items []*sType) *sType {
	if len(items) == 1 {
		return items[0]
	}
	p := 1
	for p < len(items) {
		p *= 2
	}
	h := len(items) - p/2
	return internType('*', fold(items[:h]), fold(items[h:]))
}

// structure is a type's structure, as simplicity.go's types.
func structure(t *Ty) *sType { return structureOf(nil, t, nil) }

// structureOf is structure with a memo: given one, each written node's
// structure is computed once.
func structureOf(b *budget, t *Ty, memo map[*Ty]*sType) *sType {
	if s, ok := memo[t]; ok {
		return s
	}
	b.step(1)
	if isContainer(t) {
		b.enter("written")
		defer b.leave("written")
	}
	s := structureOnce(b, t, memo)
	if memo != nil {
		memo[t] = s
	}
	return s
}

func structureOnce(b *budget, t *Ty, memo map[*Ty]*sType) *sType {
	structure := func(t *Ty) *sType { return structureOf(b, t, memo) }
	switch t.K {
	case "word":
		return wordType(t.N)
	case "bool":
		return internType('+', unitType, unitType)
	case "Pubkey":
		return wordType(256)
	case "Signature":
		return wordType(512)
	case "tuple":
		if len(t.Items) == 0 {
			return unitType
		}
		var items []*sType
		for _, x := range t.Items {
			items = append(items, structure(x))
		}
		return fold(items)
	case "either":
		return internType('+', structure(t.A), structure(t.B))
	case "option":
		return internType('+', unitType, structure(t.A))
	}
	one := structure(t.A)
	items := make([]*sType, t.N)
	for i := range items {
		items[i] = one
	}
	return fold(items)
}

// StructureText is the structure of a type written out.
func StructureText(t *Ty) string { return structureText(structure(t)) }

// BitWidth is the bit width of a type's structure.
func BitWidth(t *Ty) uint64 { return bitWidth(structure(t)) }

func asInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok || !isInt(n) {
		return 0, false
	}
	x, err := n.Int64()
	return x, err == nil
}

// ValueBits reads a JSON value of a type into its bits, in Simplicity's
// compact encoding.
func ValueBits(t *Ty, v any) ([]byte, error) {
	var out []byte
	bad := fmt.Errorf("%v is not a value of type %s", v, t)
	var put func(t *Ty, x any) error
	put = func(t *Ty, x any) error {
		switch {
		case t.K == "word" && t.N <= 4:
			n, ok := asInt(x)
			if !ok || n >= 1<<uint(t.N) {
				return bad
			}
			for i := t.N - 1; i >= 0; i-- {
				out = append(out, byte(n>>uint(i)&1))
			}
		case t.K == "word" || t.K == "Pubkey" || t.K == "Signature":
			width := t.N / 8
			if t.K == "Pubkey" {
				width = 32
			} else if t.K == "Signature" {
				width = 64
			}
			s, ok := x.(string)
			if !ok {
				return bad
			}
			b, err := unhex(s, width)
			if err != nil {
				return bad
			}
			for _, c := range b {
				for i := 7; i >= 0; i-- {
					out = append(out, c>>uint(i)&1)
				}
			}
		case t.K == "bool":
			b, ok := x.(bool)
			if !ok {
				return bad
			}
			if b {
				out = append(out, 1)
			} else {
				out = append(out, 0)
			}
		case t.K == "tuple" && len(t.Items) == 0:
			if x != nil {
				return bad
			}
		case t.K == "tuple" || t.K == "array":
			items := t.Items
			if t.K == "array" {
				items = make([]*Ty, t.N)
				for i := range items {
					items[i] = t.A
				}
			}
			arr, ok := x.([]any)
			if !ok || len(arr) != len(items) {
				return bad
			}
			for i, it := range items {
				if err := put(it, arr[i]); err != nil {
					return err
				}
			}
		default:
			m, ok := x.(map[string]any)
			if !ok || len(m) != 1 {
				return bad
			}
			for key, y := range m {
				switch {
				case t.K == "either" && key == "left":
					out = append(out, 0)
					return put(t.A, y)
				case t.K == "either" && key == "right":
					out = append(out, 1)
					return put(t.B, y)
				case t.K == "option" && key == "none" && y == nil:
					out = append(out, 0)
				case t.K == "option" && key == "some":
					out = append(out, 1)
					return put(t.A, y)
				default:
					return bad
				}
			}
		}
		return nil
	}
	if err := put(t, v); err != nil {
		return nil, err
	}
	return out, nil
}

// BitsValue reads bits back into the JSON value of a type, and the position
// after it.
func BitsValue(t *Ty, bits []byte, at int) (any, int, error) {
	runOut := errors.New("the bits run out")
	take := func(n int) ([]byte, error) {
		if at+n > len(bits) {
			return nil, runOut
		}
		v := bits[at : at+n]
		at += n
		return v, nil
	}
	toHex := func(b []byte) string {
		out := make([]byte, len(b)/8)
		for i := range out {
			for j := 0; j < 8; j++ {
				out[i] = out[i]<<1 | b[8*i+j]
			}
		}
		return hex.EncodeToString(out)
	}
	var get func(t *Ty) (any, error)
	get = func(t *Ty) (any, error) {
		switch t.K {
		case "word", "Pubkey", "Signature":
			n := t.N
			if t.K == "Pubkey" {
				n = 256
			} else if t.K == "Signature" {
				n = 512
			}
			b, err := take(n)
			if err != nil {
				return nil, err
			}
			if t.K == "word" && t.N <= 4 {
				x := 0
				for _, c := range b {
					x = x<<1 | int(c)
				}
				return json.Number(strconv.Itoa(x)), nil
			}
			return toHex(b), nil
		case "bool":
			b, err := take(1)
			if err != nil {
				return nil, err
			}
			return b[0] == 1, nil
		case "tuple", "array":
			items := t.Items
			if t.K == "array" {
				items = make([]*Ty, t.N)
				for i := range items {
					items[i] = t.A
				}
			}
			if len(items) == 0 {
				return nil, nil
			}
			out := make([]any, len(items))
			for i, it := range items {
				x, err := get(it)
				if err != nil {
					return nil, err
				}
				out[i] = x
			}
			return out, nil
		}
		b, err := take(1)
		if err != nil {
			return nil, err
		}
		key, inner := "left", t.A
		if t.K == "either" && b[0] == 1 {
			key, inner = "right", t.B
		}
		if t.K == "option" {
			if b[0] == 0 {
				return map[string]any{"none": nil}, nil
			}
			key = "some"
		}
		x, err := get(inner)
		if err != nil {
			return nil, err
		}
		return map[string]any{key: x}, nil
	}
	v, err := get(t)
	return v, at, err
}

// ---------------------------------------------------------------------------
// The file.

type wit3 struct {
	name, ty, source, role string
	hasType, hasRole       bool
}

type leaf3 struct {
	kind         string // "simplicity", "tapscript" or "data"
	name         string
	program      []byte
	cmr          string
	maxCostWU    int64
	witness      []wit3
	witnessNodes []string
	items        []item
	values       []string
}

type tree3 struct {
	branch bool
	a, b   *tree3
	leaf   *leaf3
}

type path3 struct {
	name, leaf, signer string
	hasLeaf, hasSigner bool
	selectWitness      string
	selectBranch       []string
	hasSelect          bool
	continues          map[string]string
	hasContinues       bool
}

type desc3 struct {
	params, slots []field
	tree          *tree3
	paths         []path3
}

func objFields(v any, at string, required, optional []string) (map[string]any, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", at)
	}
	for _, k := range sortedKeys(o) {
		if !contains(required, k) && !contains(optional, k) {
			return nil, fmt.Errorf("%s: unknown field %s", at, k)
		}
	}
	for _, k := range required {
		if _, ok := o[k]; !ok {
			return nil, fmt.Errorf("%s: missing field %s", at, k)
		}
	}
	return o, nil
}

func getStr(o map[string]any, k, at string) (string, error) {
	s, ok := o[k].(string)
	if !ok {
		return "", fmt.Errorf("%s.%s is not a string", at, k)
	}
	return s, nil
}

func getList(o map[string]any, k, at string) ([]any, error) {
	l, ok := o[k].([]any)
	if !ok {
		return nil, fmt.Errorf("%s.%s is not an array", at, k)
	}
	return l, nil
}

func strList(l []any) ([]string, bool) {
	out := make([]string, len(l))
	for i, x := range l {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

var b64Alphabet = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)

// b64DecodeStrict reads standard, padded base64, refusing any spelling but
// the one its bytes give.
func b64DecodeStrict(s string) ([]byte, error) {
	bad := errors.New("program is not canonical base64")
	if len(s)%4 != 0 || !b64Alphabet.MatchString(s) {
		return nil, bad
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, bad
	}
	return b, nil
}

func readWitness3(v any, at string, tapscript bool) (wit3, error) {
	var o map[string]any
	var err error
	if tapscript {
		o, err = objFields(v, at, []string{"name", "source"}, []string{"type", "role", "label"})
	} else {
		o, err = objFields(v, at, []string{"name", "type", "source"}, []string{"role", "label"})
	}
	if err != nil {
		return wit3{}, err
	}
	var w wit3
	if w.name, err = getStr(o, "name", at); err != nil {
		return w, err
	}
	if w.source, err = getStr(o, "source", at); err != nil {
		return w, err
	}
	if _, ok := o["type"]; ok {
		if w.ty, err = getStr(o, "type", at); err != nil {
			return w, err
		}
		w.hasType = true
	}
	if _, ok := o["role"]; ok {
		if w.role, err = getStr(o, "role", at); err != nil {
			return w, err
		}
		w.hasRole = true
	}
	if _, ok := o["label"]; ok {
		if _, err = getStr(o, "label", at); err != nil {
			return w, err
		}
	}
	return w, nil
}

func readNode3(v any, depth int, at string) (*tree3, error) {
	if depth > maxTreeDepth {
		return nil, fmt.Errorf("%s: the tree is deeper than %d", at, maxTreeDepth)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", at)
	}
	if _, ok := obj["branch"]; ok {
		if _, err := objFields(v, at, []string{"branch"}, nil); err != nil {
			return nil, err
		}
		arr, ok := obj["branch"].([]any)
		if !ok || len(arr) != 2 {
			return nil, fmt.Errorf("%s.branch is not an array of two nodes", at)
		}
		a, err := readNode3(arr[0], depth+1, at+".branch[0]")
		if err != nil {
			return nil, err
		}
		b, err := readNode3(arr[1], depth+1, at+".branch[1]")
		if err != nil {
			return nil, err
		}
		return &tree3{branch: true, a: a, b: b}, nil
	}
	for _, k := range sortedKeys(obj) {
		if !contains([]string{"leaf", "simplicity", "tapscript", "data", "witness"}, k) {
			return nil, fmt.Errorf("%s: unknown field %s", at, k)
		}
	}
	if _, ok := obj["leaf"]; !ok {
		return nil, fmt.Errorf("%s: missing field leaf", at)
	}
	var kinds []string
	for _, k := range []string{"simplicity", "tapscript", "data"} {
		if _, ok := obj[k]; ok {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) != 1 {
		return nil, fmt.Errorf("%s: a leaf has exactly one of simplicity, tapscript and data", at)
	}
	name, ok := obj["leaf"].(string)
	if !ok {
		return nil, fmt.Errorf("%s.leaf is not a string", at)
	}
	switch kinds[0] {
	case "simplicity":
		if _, err := objFields(v, at, []string{"leaf", "simplicity"}, nil); err != nil {
			return nil, err
		}
		sat := at + ".simplicity"
		s, err := objFields(obj["simplicity"], sat, []string{"program", "cmr", "max_cost_wu", "witness", "witness_nodes"},
			[]string{"source", "source_sha256", "compiler"})
		if err != nil {
			return nil, err
		}
		if src, ok := s["source"]; ok {
			ss, isStr := src.(string)
			if !isStr || !sourceName.MatchString(ss) {
				return nil, fmt.Errorf("%s: source %v is not a file name of the form <name>.simf beside the descriptor", sat, src)
			}
		}
		if _, ok := s["source_sha256"]; ok {
			h, err := getStr(s, "source_sha256", sat)
			if err != nil {
				return nil, err
			}
			if _, err := unhex(h, 32); err != nil {
				return nil, err
			}
		}
		if c, ok := s["compiler"]; ok {
			co, err := objFields(c, sat+".compiler", []string{"name", "version"}, nil)
			if err != nil {
				return nil, err
			}
			for _, k := range []string{"name", "version"} {
				if _, err := getStr(co, k, sat); err != nil {
					return nil, err
				}
			}
		}
		prog, err := getStr(s, "program", sat)
		if err != nil {
			return nil, err
		}
		cmr, err := getStr(s, "cmr", sat)
		if err != nil {
			return nil, err
		}
		if _, err := unhex(cmr, 32); err != nil {
			return nil, err
		}
		program, err := b64DecodeStrict(prog)
		if err != nil {
			return nil, err
		}
		maxCost, ok := asInt(s["max_cost_wu"])
		if !ok {
			return nil, fmt.Errorf("%s.max_cost_wu is not an integer", sat)
		}
		wl, err := getList(s, "witness", sat)
		if err != nil {
			return nil, err
		}
		var wits []wit3
		for i, w := range wl {
			x, err := readWitness3(w, fmt.Sprintf("%s.witness[%d]", sat, i), false)
			if err != nil {
				return nil, err
			}
			wits = append(wits, x)
		}
		nl, err := getList(s, "witness_nodes", sat)
		if err != nil {
			return nil, err
		}
		nodes, ok := strList(nl)
		if !ok {
			return nil, fmt.Errorf("%s.witness_nodes holds a value that is not a name", sat)
		}
		return &tree3{leaf: &leaf3{kind: "simplicity", name: name, program: program, cmr: cmr, maxCostWU: maxCost,
			witness: wits, witnessNodes: nodes}}, nil
	case "tapscript":
		if _, err := objFields(v, at, []string{"leaf", "tapscript", "witness"}, nil); err != nil {
			return nil, err
		}
		n, err := readNode(map[string]any{"leaf": name, "tapscript": obj["tapscript"]}, 0, at)
		if err != nil {
			return nil, err
		}
		wl, err := getList(obj, "witness", at)
		if err != nil {
			return nil, err
		}
		var wits []wit3
		for i, w := range wl {
			x, err := readWitness3(w, fmt.Sprintf("%s.witness[%d]", at, i), true)
			if err != nil {
				return nil, err
			}
			wits = append(wits, x)
		}
		return &tree3{leaf: &leaf3{kind: "tapscript", name: name, items: n.items, witness: wits}}, nil
	}
	if _, err := objFields(v, at, []string{"leaf", "data"}, nil); err != nil {
		return nil, err
	}
	l, ok := obj["data"].([]any)
	values, ok2 := strList(l)
	if !ok || !ok2 {
		return nil, fmt.Errorf("%s.data holds a value that is not a name", at)
	}
	return &tree3{leaf: &leaf3{kind: "data", name: name, values: values}}, nil
}

func readPath3(v any, at string) (path3, error) {
	var p path3
	o, err := objFields(v, at, []string{"name", "who", "effect"}, []string{"leaf", "select", "signer", "continues"})
	if err != nil {
		return p, err
	}
	for _, k := range []string{"name", "who", "effect"} {
		if _, err := getStr(o, k, at); err != nil {
			return p, err
		}
	}
	p.name = str(o, "name")
	if _, ok := o["leaf"]; ok {
		if p.leaf, err = getStr(o, "leaf", at); err != nil {
			return p, err
		}
		p.hasLeaf = true
	}
	if _, ok := o["signer"]; ok {
		if p.signer, err = getStr(o, "signer", at); err != nil {
			return p, err
		}
		p.hasSigner = true
	}
	if sv, ok := o["select"]; ok {
		sat := at + ".select"
		s, err := objFields(sv, sat, []string{"witness", "branch"}, nil)
		if err != nil {
			return p, err
		}
		if p.selectWitness, err = getStr(s, "witness", sat); err != nil {
			return p, err
		}
		bl, err := getList(s, "branch", sat)
		if err != nil {
			return p, err
		}
		branch, ok := strList(bl)
		if !ok {
			return p, fmt.Errorf("%s.branch holds a value that is not a constructor", sat)
		}
		p.selectBranch, p.hasSelect = branch, true
	}
	if cv, ok := o["continues"]; ok {
		cat := at + ".continues"
		c, err := objFields(cv, cat, []string{"slots"}, nil)
		if err != nil {
			return p, err
		}
		slots, ok := c["slots"].(map[string]any)
		if !ok {
			return p, fmt.Errorf("%s.slots is not an object", cat)
		}
		p.continues = map[string]string{}
		for _, k := range sortedKeys(slots) {
			s, ok := slots[k].(string)
			if !ok {
				return p, fmt.Errorf("%s.slots.%s is not a string", cat, k)
			}
			p.continues[k] = s
		}
		p.hasContinues = true
	}
	return p, nil
}

func leaves3(t *tree3) []*leaf3 {
	if t.branch {
		return append(leaves3(t.a), leaves3(t.b)...)
	}
	return []*leaf3{t.leaf}
}

// model3 is the version 2 model of a version 3 tree: what an instance's
// output is derived from.
func model3(t map[string]any, tree *tree3) *model {
	kp, has := t["key_path"]
	kps, _ := kp.(string)
	m := &model{internalKey: str(t, "internal_key"), keyPath: kps, hasKeyPath: has,
		params: fields(t["params"]), slots: fields(t["slots"])}
	var conv func(n *tree3) *node
	conv = func(n *tree3) *node {
		if n.branch {
			return &node{kind: "branch", a: conv(n.a), b: conv(n.b)}
		}
		l := n.leaf
		switch l.kind {
		case "simplicity":
			return &node{kind: "simplicity", name: l.name, cmr: l.cmr, sha: strings.Repeat("00", 32), source: "program.simf"}
		case "tapscript":
			return &node{kind: "tapscript", name: l.name, items: l.items}
		}
		return &node{kind: "data", name: l.name, values: l.values}
	}
	m.tree = conv(tree)
	m.paths = paths(t["paths"])
	return m
}

func nameOK(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func checkName3(s, what string) error {
	if !nameOK(s) {
		return fmt.Errorf("%s name %q is not 1 to 64 of A-Z a-z 0-9 _ -", what, s)
	}
	return nil
}

func fromInstance(src string) bool {
	return strings.HasPrefix(src, "param:") || strings.HasPrefix(src, "slot:")
}

// parseV3 reads and checks a version 3 descriptor, decoded as JSON.
func parseV3(raw []byte, top map[string]any) (Descriptor, error) {
	var d Descriptor
	d.Version = 3
	if _, err := objFields(top, "descriptor", []string{"descriptor", "template", "template_hash", "chains"}, []string{"measured"}); err != nil {
		return d, err
	}
	t, err := objFields(top["template"], "template",
		[]string{"name", "version", "summary", "internal_key", "params", "slots", "budget", "tree", "paths"},
		[]string{"key_path"})
	if err != nil {
		return d, err
	}
	if err := checkASCII(t, "template"); err != nil {
		return d, err
	}
	for _, k := range []string{"name", "summary", "internal_key"} {
		if _, err := getStr(t, k, "template"); err != nil {
			return d, err
		}
	}
	if _, ok := t["key_path"]; ok {
		if _, err := getStr(t, "key_path", "template"); err != nil {
			return d, err
		}
	}
	if _, ok := asInt(t["version"]); !ok {
		return d, errors.New("template.version is not an integer")
	}
	if err := checkShape(top["chains"], descriptorShape(templateV2)["chains"], "chains"); err != nil {
		return d, err
	}
	b, err := objFields(t["budget"], "template.budget", []string{"per_witness_byte", "offset", "max"}, nil)
	if err != nil {
		return d, err
	}
	for _, k := range []string{"per_witness_byte", "offset", "max"} {
		if _, ok := asInt(b[k]); !ok {
			return d, fmt.Errorf("template.budget.%s is not an integer", k)
		}
	}
	for _, group := range []string{"params", "slots"} {
		l, err := getList(t, group, "template")
		if err != nil {
			return d, err
		}
		for i, p := range l {
			if err := checkShape(p, paramShape, fmt.Sprintf("template.%s[%d]", group, i)); err != nil {
				return d, err
			}
		}
	}
	tree, err := readNode3(t["tree"], 0, "template.tree")
	if err != nil {
		return d, err
	}
	pl, err := getList(t, "paths", "template")
	if err != nil {
		return d, err
	}
	var ps []path3
	for i, p := range pl {
		x, err := readPath3(p, fmt.Sprintf("template.paths[%d]", i))
		if err != nil {
			return d, err
		}
		ps = append(ps, x)
	}
	var parts struct {
		Template json.RawMessage `json:"template"`
	}
	if err := json.Unmarshal(raw, &parts); err != nil {
		return d, err
	}
	h, err := TemplateHash(parts.Template)
	if err != nil {
		return d, err
	}
	if h != top["template_hash"] {
		return d, errors.New("template_hash does not match the template")
	}
	for _, c := range top["chains"].([]any) {
		cm := c.(map[string]any)
		if g, ok := cm["genesis"].(string); ok {
			if _, err := unhex(g, 32); err != nil {
				return d, fmt.Errorf("chain %s: genesis: %v", str(cm, "name"), err)
			}
		}
		d.Chains = append(d.Chains, Chain{Name: str(cm, "name"), Bech32HRP: str(cm, "bech32_hrp")})
	}
	m := model3(t, tree)
	if err := m.check(); err != nil {
		return d, err
	}
	if got := fmt.Sprint(asIntOr(b["per_witness_byte"]), asIntOr(b["offset"]), asIntOr(b["max"])); got != "4 50 4000050" {
		return d, fmt.Errorf("budget %v is not the rule a Sequentia node applies", b)
	}
	x := &desc3{params: m.params, slots: m.slots, tree: tree, paths: ps}
	if err := x.check(); err != nil {
		return d, err
	}
	d.Template, d.TemplateHash, d.model, d.template, d.v3 = parts.Template, h, m, t, x
	return d, nil
}

func asIntOr(v any) int64 {
	x, _ := asInt(v)
	return x
}

func (x *desc3) param(n string) (field, bool) {
	for _, p := range x.params {
		if p.name == n {
			return p, true
		}
	}
	return field{}, false
}

func (x *desc3) slot(n string) (field, bool) {
	for _, p := range x.slots {
		if p.name == n {
			return p, true
		}
	}
	return field{}, false
}

func (x *desc3) check() error {
	ls := leaves3(x.tree)
	names := map[string]bool{}
	type named struct{ n, what string }
	var all []named
	for _, p := range x.params {
		all = append(all, named{p.name, "parameter"})
	}
	for _, p := range x.slots {
		all = append(all, named{p.name, "slot"})
	}
	for _, p := range x.paths {
		all = append(all, named{p.name, "path"})
	}
	for _, l := range ls {
		all = append(all, named{l.name, "leaf"})
	}
	for _, a := range all {
		if err := checkName3(a.n, a.what); err != nil {
			return err
		}
		if names[a.n] {
			return fmt.Errorf("%s names two of the template's parameters, slots, paths and leaves", a.n)
		}
		names[a.n] = true
	}
	seen := map[string]string{}
	for _, l := range ls {
		if l.kind == "data" {
			continue
		}
		tap := l.kind == "tapscript"
		if len(l.witness) > maxWitnesses {
			return fmt.Errorf("leaf %s declares %d witnesses, more than %d", l.name, len(l.witness), maxWitnesses)
		}
		here := map[string]bool{}
		for _, w := range l.witness {
			if err := checkName3(w.name, "witness"); err != nil {
				return err
			}
			if here[w.name] {
				return fmt.Errorf("leaf %s: witness %s is named twice", l.name, w.name)
			}
			here[w.name] = true
			if w.hasRole && !contains(roles, w.role) {
				return fmt.Errorf("leaf %s: witness %s: role %s is not allowed", l.name, w.name, w.role)
			}
			if err := x.checkSource(l.name, w, l.witness, tap); err != nil {
				return err
			}
			if !fromInstance(w.source) && names[w.name] {
				return fmt.Errorf("leaf %s: witness %s is a name of the template", l.name, w.name)
			}
			key := fmt.Sprintf("%v|%s|%s", w.hasType, w.ty, w.source)
			if prev, ok := seen[w.name]; ok && prev != key {
				return fmt.Errorf("witness %s differs between leaves in type or source", w.name)
			}
			seen[w.name] = key
		}
		if tap {
			for _, w := range l.witness {
				if !strings.HasPrefix(w.source, "signature:bip341_default:") {
					continue
				}
				k := strings.TrimPrefix(w.source, "signature:bip341_default:")
				ok := false
				for i := 0; i+1 < len(l.items); i++ {
					a, b := l.items[i], l.items[i+1]
					if a.k == "push" && a.p == k && b.k == "bytes" && len(b.b) > 0 && (b.b[0] == 0xac || b.b[0] == 0xad || b.b[0] == 0xba) {
						ok = true
					}
				}
				if !ok {
					return fmt.Errorf("leaf %s: witness %s: %s is not pushed right before a signature opcode", l.name, w.name, k)
				}
			}
		}
	}
	for _, l := range ls {
		if l.kind == "simplicity" {
			if err := checkProgram3Guarded(l); err != nil {
				return fmt.Errorf("leaf %s: %v", l.name, err)
			}
		}
	}
	byLeaf := map[string][]path3{}
	var order []string
	for _, p := range x.paths {
		if p.hasLeaf {
			if _, ok := byLeaf[p.leaf]; !ok {
				order = append(order, p.leaf)
			}
			byLeaf[p.leaf] = append(byLeaf[p.leaf], p)
		} else if p.hasSelect || p.hasSigner || p.hasContinues {
			return fmt.Errorf("path %s: the key path has no select, signer or continues", p.name)
		}
	}
	for _, lname := range order {
		var l *leaf3
		for _, c := range ls {
			if c.name == lname {
				l = c
			}
		}
		ps := byLeaf[lname]
		if err := checkSelects(lname, ps, l.witness); err != nil {
			return err
		}
		for _, p := range ps {
			if p.hasSigner {
				if err := checkSigner(p, l.kind, l.witness); err != nil {
					return err
				}
			}
			if p.hasContinues {
				if err := x.checkContinues(p, l.witness); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (x *desc3) checkSource(lname string, w wit3, wits []wit3, tap bool) error {
	bad := func(why string) error { return fmt.Errorf("leaf %s: witness %s: %s", lname, w.name, why) }
	src := w.source
	if tap {
		if strings.HasPrefix(src, "signature:bip341_default:") {
			if w.hasType {
				return bad("a signature item has no type")
			}
			k := strings.TrimPrefix(src, "signature:bip341_default:")
			if p, ok := x.param(k); !ok || p.ty != "Pubkey" {
				return bad(k + " is no Pubkey parameter")
			}
			return nil
		}
		if src == "spender" {
			m := regexp.MustCompile(`^bytes<([1-9][0-9]*)>$`).FindStringSubmatch(w.ty)
			if !w.hasType || m == nil {
				return bad(fmt.Sprintf("type %q is not bytes<n>", w.ty))
			}
			if n, _ := strconv.Atoi(m[1]); n > maxTapscript {
				return bad(fmt.Sprintf("bytes<%s> is over the limit of 80 bytes", m[1]))
			}
			return nil
		}
		return bad("source " + src + " is not one the specification lists")
	}
	ty, err := ParseType(w.ty)
	if err != nil {
		return err
	}
	if w.role == "pubkey" && ty.K != "Pubkey" {
		return bad("a pubkey is of type Pubkey")
	}
	if w.role == "sequence" && !(ty.K == "word" && ty.N == 32) {
		return bad("a sequence is of type u32")
	}
	for _, g := range []struct {
		prefix, kind string
		get          func(string) (field, bool)
	}{{"param:", "parameter", x.param}, {"slot:", "slot", x.slot}} {
		if !strings.HasPrefix(src, g.prefix) {
			continue
		}
		n := strings.TrimPrefix(src, g.prefix)
		f, ok := g.get(n)
		if !ok {
			return bad(n + " is no " + g.kind)
		}
		if w.name != n {
			return bad(fmt.Sprintf("it takes %s%s and so is named %s", g.prefix, n, n))
		}
		if f.ty != w.ty {
			return bad(fmt.Sprintf("type %s is not the %s's %s", w.ty, g.kind, f.ty))
		}
		return nil
	}
	if src == "spender" {
		return nil
	}
	if strings.HasPrefix(src, "signature:sig_all_hash:") {
		if ty.K != "Signature" {
			return bad("a signature is of type Signature, by a Pubkey parameter")
		}
		rest := strings.TrimPrefix(src, "signature:sig_all_hash:")
		if strings.HasPrefix(rest, "spender:") {
			k := strings.TrimPrefix(rest, "spender:")
			for _, o := range wits {
				if o.name == k && o.source == "spender" && o.ty == "Pubkey" {
					return nil
				}
			}
			return bad(k + " is no spender witness of type Pubkey")
		}
		p, ok := x.param(rest)
		if !ok {
			return bad(rest + " is no parameter")
		}
		if p.ty != "Pubkey" {
			return bad("a signature is of type Signature, by a Pubkey parameter")
		}
		return nil
	}
	return bad("source " + src + " is not one the specification lists")
}

// checkProgram3Guarded checks a leaf's program within a reading of its own.
func checkProgram3Guarded(l *leaf3) (err error) {
	b := &budget{}
	defer b.finish()
	defer guard(&err)
	return checkProgram3(b, l)
}

// checkProgram3 checks a leaf's program in the order the format gives:
// decode (refusing a type too deep or a witness too wide), the root, the
// witness nodes' written leaves in all, the types, and only then the cost.
func checkProgram3(b *budget, l *leaf3) error {
	if len(l.program) > maxProgramBytes {
		return fmt.Errorf("the program is %d bytes, more than the limit of %d", len(l.program), maxProgramBytes)
	}
	nodes, err := decodeProgramB(b, l.program, false)
	if err != nil {
		return fmt.Errorf("the program does not decode: %v", err)
	}
	if r := programRoot(nodes); r != l.cmr {
		return fmt.Errorf("cmr is %s, the program's commitment root is %s", l.cmr, r)
	}
	wnodes := witnessNodeList(nodes)
	if len(wnodes) != len(l.witnessNodes) {
		return fmt.Errorf("witness_nodes lists %d names, the program has %d witness nodes", len(l.witnessNodes), len(wnodes))
	}
	declared := map[string]wit3{}
	for _, w := range l.witness {
		declared[w.name] = w
	}
	written := map[string]*Ty{}
	counts := map[string]int{}
	total := 0
	for i, n := range l.witnessNodes {
		w, ok := declared[n]
		if !ok {
			return fmt.Errorf("witness_nodes[%d] names %s, which is no declared witness", i, n)
		}
		if _, ok := written[n]; !ok {
			ty, err := parseTypeB(b, w.ty)
			if err != nil {
				return err
			}
			written[n], counts[n] = ty, leafCountB(b, ty)
		}
		total += counts[n]
		if total > maxTypeLeaves && limitOn("nodes") {
			return fmt.Errorf("the leaf's witness nodes have more than %d leaves in all, over the limit of %d", maxTypeLeaves, maxTypeLeaves)
		}
	}
	for i, n := range l.witnessNodes {
		w, ty := declared[n], written[n]
		if structureOf(b, ty, nil) != wnodes[i].target {
			return fmt.Errorf("witness node %d (%s) is of type %s, not the structure of %s", i, n, structureBrief(wnodes[i].target), w.ty)
		}
	}
	for _, w := range l.witness {
		if !fromInstance(w.source) && !contains(l.witnessNodes, w.name) {
			return fmt.Errorf("witness %s is declared and names no witness node", w.name)
		}
	}
	cp, err := costProgramB(b, nodes)
	if err != nil {
		return err
	}
	wu := int64((costMilli(cp) + 999) / 1000)
	if wu != l.maxCostWU {
		return fmt.Errorf("max_cost_wu is %d, the program's cost bound is %d", l.maxCostWU, wu)
	}
	return nil
}

func step(t *Ty, c string) *Ty {
	switch {
	case t.K == "either" && c == "left":
		return t.A
	case t.K == "either" && c == "right":
		return t.B
	case t.K == "option" && c == "none", t.K == "bool" && (c == "false" || c == "true"):
		return &Ty{K: "tuple"}
	case t.K == "option" && c == "some":
		return t.A
	}
	return nil
}

var constructors = map[string][2]string{"either": {"left", "right"}, "option": {"none", "some"}, "bool": {"false", "true"}}

func partitions(t *Ty, prefixes [][]string) bool {
	for _, p := range prefixes {
		if len(p) == 0 {
			return len(prefixes) == 1
		}
	}
	cs, ok := constructors[t.K]
	if !ok {
		return false
	}
	for _, c := range cs {
		var tails [][]string
		for _, p := range prefixes {
			if p[0] == c {
				tails = append(tails, p[1:])
			}
		}
		if len(tails) == 0 || !partitions(step(t, c), tails) {
			return false
		}
	}
	return true
}

func checkSelects(lname string, ps []path3, wits []wit3) error {
	if len(ps) == 1 {
		if ps[0].hasSelect {
			return fmt.Errorf("path %s: select is refused on a path whose leaf has one path", ps[0].name)
		}
		return nil
	}
	witness := ""
	var wtype *Ty
	for _, p := range ps {
		if !p.hasSelect {
			return fmt.Errorf("path %s: select is required, since leaf %s has more than one path", p.name, lname)
		}
		var w *wit3
		for i := range wits {
			if wits[i].name == p.selectWitness && wits[i].source == "spender" && wits[i].hasType {
				w = &wits[i]
			}
		}
		if w == nil {
			return fmt.Errorf("path %s: select names %s, which is no spender witness of leaf %s", p.name, p.selectWitness, lname)
		}
		t, err := ParseType(w.ty)
		if err != nil {
			return err
		}
		cur := t
		for _, c := range p.selectBranch {
			next := step(cur, c)
			if next == nil {
				return fmt.Errorf("path %s: select step %s does not apply to type %s", p.name, c, cur)
			}
			cur = next
		}
		if witness == "" {
			witness, wtype = p.selectWitness, t
		} else if witness != p.selectWitness {
			return fmt.Errorf("leaf %s: its paths select by more than one witness (%s, %s)", lname, witness, p.selectWitness)
		}
	}
	var prefixes [][]string
	for _, p := range ps {
		prefixes = append(prefixes, p.selectBranch)
	}
	if !partitions(wtype, prefixes) {
		return fmt.Errorf("leaf %s: the paths' selects do not partition the type of %s: some value matches none or two", lname, witness)
	}
	return nil
}

func checkSigner(p path3, kind string, wits []wit3) error {
	for _, w := range wits {
		if w.name != p.signer {
			continue
		}
		if kind == "simplicity" && !strings.HasPrefix(w.source, "signature:sig_all_hash:") {
			return fmt.Errorf("path %s: signer %s is not a signature witness (signature:sig_all_hash:...)", p.name, p.signer)
		}
		if kind == "tapscript" && !strings.HasPrefix(w.source, "signature:bip341_default:") {
			return fmt.Errorf("path %s: signer %s is not a signature item (signature:bip341_default:...)", p.name, p.signer)
		}
		return nil
	}
	return fmt.Errorf("path %s: signer %s names no witness of its leaf", p.name, p.signer)
}

func (x *desc3) checkContinues(p path3, wits []wit3) error {
	var want, got []string
	for _, s := range x.slots {
		want = append(want, s.name)
	}
	for k := range p.continues {
		got = append(got, k)
	}
	sort.Strings(want)
	sort.Strings(got)
	if !reflect.DeepEqual(want, got) && !(len(want) == 0 && len(got) == 0) {
		return fmt.Errorf("path %s: continues lists %v; it lists every slot of the template, %v", p.name, got, want)
	}
	for _, slot := range got {
		how := p.continues[slot]
		if how == "same" {
			continue
		}
		if !strings.HasPrefix(how, "witness:") {
			return fmt.Errorf("path %s: continues %s: %s is not same or witness:W", p.name, slot, how)
		}
		w := strings.TrimPrefix(how, "witness:")
		var decl *wit3
		for i := range wits {
			if wits[i].name == w {
				decl = &wits[i]
			}
		}
		if decl == nil {
			return fmt.Errorf("path %s: continues %s: %s is no witness of its leaf", p.name, slot, w)
		}
		s, _ := x.slot(slot)
		a, err1 := ParseType(decl.ty)
		b, err2 := ParseType(s.ty)
		if err1 != nil || err2 != nil || a.String() != b.String() {
			return fmt.Errorf("path %s: continues %s: witness %s is of type %s, not the slot's %s", p.name, slot, w, decl.ty, s.ty)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// The forms a wallet reads.

// ReadableForm is the form a leaf is read in, or "" when it is unreadable.
// values, when not nil, are the instance's parameter values.
func ReadableForm(d Descriptor, leaf string, values map[string]string) string {
	x := d.v3
	if x == nil {
		return ""
	}
	isKey := func(k string) bool {
		p, ok := x.param(k)
		return ok && p.ty == "Pubkey" && p.role == "pubkey"
	}
	var l *leaf3
	for _, c := range leaves3(x.tree) {
		if c.name == leaf {
			l = c
		}
	}
	if l == nil {
		return ""
	}
	isBytes := func(it item, b ...byte) bool { return it.k == "bytes" && string(it.b) == string(b) }
	switch l.kind {
	case "tapscript":
		it := l.items
		if len(it) == 2 && it[0].k == "push" && isKey(it[0].p) && isBytes(it[1], 0xac) {
			return Forms[0]
		}
		if len(it) == 4 && it[0].k == "num" && it[2].k == "push" && isKey(it[2].p) && isBytes(it[3], 0xac) && it[1].k == "bytes" {
			p, ok := x.param(it[0].p)
			if !ok || p.ty != "u32" {
				return ""
			}
			if isBytes(it[1], 0xb1, 0x75) && (p.role == "height" || p.role == "time") {
				if v, ok := values[p.name]; ok && values != nil {
					n, _ := strconv.ParseUint(v, 16, 32)
					okv := n != 0 && ((p.role == "height" && n < 500000000) || (p.role == "time" && n >= 500000000))
					if !okv {
						return ""
					}
				}
				return Forms[2]
			}
			if isBytes(it[1], 0xb2, 0x75) && p.role == "sequence" {
				return Forms[3]
			}
		}
		return ""
	case "simplicity":
		if l.cmr != oneKeyRoot {
			return ""
		}
		var sibling func(n *tree3) *tree3
		sibling = func(n *tree3) *tree3 {
			if !n.branch {
				return nil
			}
			if !n.a.branch && n.a.leaf.name == leaf {
				return n.b
			}
			if !n.b.branch && n.b.leaf.name == leaf {
				return n.a
			}
			if s := sibling(n.a); s != nil {
				return s
			}
			return sibling(n.b)
		}
		s := sibling(x.tree)
		if s != nil && !s.branch && s.leaf.kind == "data" && len(s.leaf.values) == 1 && isKey(s.leaf.values[0]) {
			return Forms[1]
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// The witness stack and the annex.

// StackSize is the size of a witness stack as consensus serializes it.
func StackSize(items [][]byte) int {
	n := len(compactSize(len(items)))
	for _, i := range items {
		n += len(compactSize(len(i))) + len(i)
	}
	return n
}

// StackBudget is the budget a stack earns: min(4 × size + 50, 4,000,050).
func StackBudget(items [][]byte) uint64 {
	b := uint64(4*StackSize(items) + 50)
	if b > 4000050 {
		b = 4000050
	}
	return b
}

// AnnexFor is nil when the stack covers the cost, else the smallest annex
// (0x50, then zeros) that does.
func AnnexFor(items [][]byte, costWU uint64) ([]byte, error) {
	if StackBudget(items) >= costWU {
		return nil, nil
	}
	for n := 1; n <= maxAnnex; n++ {
		annex := make([]byte, n)
		annex[0] = 0x50
		if StackBudget(append(append([][]byte{}, items...), annex)) >= costWU {
			return annex, nil
		}
	}
	return nil, fmt.Errorf("a cost of %d weight units needs an annex longer than %d bytes", costWU, maxAnnex)
}

// PrunedCost is the cost bound of a spend's pruned program, in milli weight units.
// PrunedCost is a spend's pruned program's cost bound, from its types alone;
// its witness data is then read, and must be the program's.
func PrunedCost(witness, program []byte) (cost uint64, err error) {
	b := &budget{}
	defer b.finish()
	defer guard(&err)
	defer func() {
		if err != nil {
			err = fmt.Errorf("the pruned program does not decode: %v", err)
		}
	}()
	if len(program) > maxProgramBytes {
		return 0, fmt.Errorf("the program is %d bytes, more than the limit of %d", len(program), maxProgramBytes)
	}
	nodes, err := decodeProgramB(b, program, true)
	if err != nil {
		return 0, err
	}
	cost = costMilli(nodes)
	if err := readWitness(b, nodes, witness); err != nil {
		return 0, err
	}
	return cost, nil
}

// ---------------------------------------------------------------------------
// Reading and following a spent state.

// WalkStack reads a spend of an instance: stack is the input's witness stack,
// witness values, pruned program, root and control block, then an annex if
// any. It returns the leaf's name and each reached witness's value.
func WalkStack(d Descriptor, params, slots map[string]string, stack [][]byte) (leaf string, values map[string]any, err error) {
	b := &budget{}
	defer b.finish()
	defer guard(&err)
	return walkStackB(b, d, params, slots, stack)
}

func walkStackB(b *budget, d Descriptor, params, slots map[string]string, stack [][]byte) (string, map[string]any, error) {
	if !(len(stack) == 4 || len(stack) == 5 && len(stack[4]) > 0 && stack[4][0] == 0x50) {
		return "", nil, errors.New("the spend's stack is not a Simplicity spend's")
	}
	x, err := DeriveTree(d, params, slots)
	if err != nil {
		return "", nil, err
	}
	for _, l := range leaves3(d.v3.tree) {
		if l.kind != "simplicity" {
			continue
		}
		if x.Leaves[l.name].ControlBlock == hex.EncodeToString(stack[3]) && hex.EncodeToString(stack[2]) == l.cmr {
			r, err := walkLeaf(b, l, stack[0], stack[1])
			return l.name, r, err
		}
	}
	return "", nil, errors.New("the spend's leaf is not a Simplicity leaf of the instance")
}

// walkLeaf reads a spend with the cheap checks first: the pruned program is
// decoded without its witness data, its root compared with the leaf's, its
// positions walked against the template's and each reached witness node's
// type checked against the written one, all before a single value is read.
func walkLeaf(b *budget, l *leaf3, witness, program []byte) (map[string]any, error) {
	if len(program) > maxProgramBytes {
		return nil, fmt.Errorf("the pruned program does not decode: the program is %d bytes, more than the limit of %d", len(program), maxProgramBytes)
	}
	template, err := decodeProgramB(b, l.program, false)
	if err != nil {
		return nil, err
	}
	pruned, err := decodeProgramB(b, program, true)
	if err != nil {
		return nil, fmt.Errorf("the pruned program does not decode: %v", err)
	}
	if r := programRoot(pruned); r != l.cmr {
		return nil, fmt.Errorf("the pruned program's root is %s, not the leaf's cmr %s", r, l.cmr)
	}
	reached, err := walkPrograms(b, template, pruned)
	if err != nil {
		return nil, err
	}
	declared := map[string]wit3{}
	for _, w := range l.witness {
		declared[w.name] = w
	}
	type written struct {
		ty   *Ty
		memo map[*Ty]*sType
	}
	types := map[string]written{}
	keys := sortedInts(reached)
	for _, k := range keys {
		name := l.witnessNodes[k]
		if _, ok := types[name]; !ok {
			ty, err := parseTypeB(b, declared[name].ty)
			if err != nil {
				return nil, err
			}
			types[name] = written{ty, map[*Ty]*sType{}}
		}
		w := types[name]
		for _, n := range reached[k] {
			if !narrows(b, n.target, structureOf(b, w.ty, w.memo)) {
				return nil, fmt.Errorf("witness %s is of type %s in the spend, which does not narrow the structure of %s", name, structureBrief(n.target), declared[name].ty)
			}
		}
	}
	if err := readWitness(b, pruned, witness); err != nil {
		return nil, fmt.Errorf("the pruned program does not decode: %v", err)
	}
	out := map[string]any{}
	for _, k := range keys {
		name := l.witnessNodes[k]
		w := types[name]
		for _, n := range reached[k] {
			v, at, err := readUnderMemo(b, w.ty, n.target, n.value, 0, w.memo)
			if err != nil {
				return nil, err
			}
			if at != len(n.value) {
				return nil, fmt.Errorf("witness %s's value is not of its type's width", name)
			}
			if prev, ok := out[name]; ok {
				joined, ok := join(prev, v)
				if !ok {
					return nil, fmt.Errorf("witness %s carries two values in one spend", name)
				}
				v = joined
			}
			out[name] = v
		}
	}
	return out, nil
}

const unitPart = "the reading needs a value from a part that is unit in the spend"

func absent() any { return map[string]any{"absent": nil} }

func isAbsent(v any) bool {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return false
	}
	x, ok := m["absent"]
	return ok && x == nil
}

func holdsAbsent(v any) bool {
	if isAbsent(v) {
		return true
	}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if holdsAbsent(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if holdsAbsent(e) {
				return true
			}
		}
	}
	return false
}

// join joins two readings of one name: a part one does not carry is taken
// from the other; false when they disagree on a part both carry.
func join(a, b any) (any, bool) {
	if isAbsent(a) {
		return b, true
	}
	if isAbsent(b) {
		return a, true
	}
	if x, ok := a.([]any); ok {
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return nil, false
		}
		out := make([]any, len(x))
		for i := range x {
			p, ok := join(x[i], y[i])
			if !ok {
				return nil, false
			}
			out[i] = p
		}
		return out, true
	}
	if x, ok := a.(map[string]any); ok && len(x) == 1 {
		y, ok := b.(map[string]any)
		if !ok || len(y) != 1 {
			return nil, false
		}
		for k, xv := range x {
			yv, ok := y[k]
			if !ok {
				return nil, false
			}
			p, ok := join(xv, yv)
			if !ok {
				return nil, false
			}
			return map[string]any{k: p}, true
		}
	}
	if reflect.DeepEqual(a, b) {
		return a, true
	}
	return nil, false
}

// narrows says whether a spend's type s narrows a declared structure t:
// equal; unit in the spend; unit in the declaration, whatever the spend's; or
// both sums, or both products, part by part.
func narrows(b *budget, s, t *sType) bool {
	// Each pair of parts is looked at once: the types are shared, and walking
	// them as trees could take time exponential in their size.
	type pair struct{ a, b *sType }
	seen := map[pair]bool{}
	stack := []pair{{s, t}}
	for len(stack) > 0 {
		b.step(1)
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if p.a == p.b || p.a == unitType || p.b == unitType || seen[p] {
			continue
		}
		seen[p] = true
		if p.a.k != p.b.k || p.a.k == '1' {
			return false
		}
		stack = append(stack, pair{p.a.b, p.b.b}, pair{p.a.a, p.b.a})
	}
	return true
}

// skipBits skips a value of the spend's type s, as the decoder reads one: a
// part of no width is never visited, and a product with a side of no width
// is passed as its other side, so every node visited reads a bit or splits
// into two parts that both hold bits.
func skipBits(b *budget, s *sType, bits []byte, at int) (int, error) {
	stack := []*sType{s}
	for len(stack) > 0 {
		b.step(1)
		x := stack[len(stack)-1].skip
		stack = stack[:len(stack)-1]
		if x == nil {
			continue
		}
		if x.k == '+' {
			if at >= len(bits) {
				return 0, errors.New("the bits run out")
			}
			bit := bits[at]
			at++
			if bit == 1 {
				stack = append(stack, x.b)
			} else {
				stack = append(stack, x.a)
			}
		} else {
			stack = append(stack, x.b, x.a)
		}
	}
	return at, nil
}

// readUnder reads a value of declared type t from bits of the spend's type
// s, which narrows t. A part unit in the declaration is skipped and reads as
// nil; a part unit in the spend only reads as {"absent": null}; a word that is
// not whole in the spend reads as {"absent": null}.
var unitTy = &Ty{K: "tuple"}

func readUnder(t *Ty, s *sType, bits []byte, at int) (v any, next int, err error) {
	b := &budget{}
	defer b.finish()
	defer guard(&err)
	memo := map[*Ty]*sType{}
	structureOf(b, t, memo)
	return readUnderMemo(b, t, s, bits, at, memo)
}

// isContainer says whether a written type holds parts: a level of a walk
// over it. A leaf's level is the walk that reads or writes its value.
func isContainer(t *Ty) bool {
	switch t.K {
	case "either", "option", "array":
		return true
	case "tuple":
		return len(t.Items) > 0
	}
	return false
}

// readUnderMemo computes each written node's structure once per reading.
func readUnderMemo(b *budget, t *Ty, s *sType, bits []byte, at int, memo map[*Ty]*sType) (any, int, error) {
	// The structure first (a memo hit once the reading has built it), so the
	// two walks do not both count this level.
	ts := structureOf(b, t, memo)
	b.step(1)
	if isContainer(t) {
		b.enter("written")
		defer b.leave("written")
	}
	if ts == unitType {
		next, err := skipBits(b, s, bits, at)
		return nil, next, err
	}
	if s == unitType {
		return absent(), at, nil
	}
	switch t.K {
	case "word", "Pubkey", "Signature":
		if s == ts {
			w := int(bitWidth(s))
			if at+w > len(bits) {
				return nil, 0, errors.New("the bits run out")
			}
			v, _, err := BitsValue(t, bits[at:at+w], 0)
			return v, at + w, err
		}
		next, err := skipBits(b, s, bits, at)
		return absent(), next, err
	case "bool", "either", "option":
		if s.k != '+' {
			return nil, 0, fmt.Errorf("the spend's type does not have the shape of %s", t)
		}
		if at >= len(bits) {
			return nil, 0, errors.New("the bits run out")
		}
		bit := bits[at]
		at++
		unit := unitTy
		left, right := unit, unit
		switch t.K {
		case "either":
			left, right = t.A, t.B
		case "option":
			right = t.A
		}
		arm, sArm := left, s.a
		if bit == 1 {
			arm, sArm = right, s.b
		}
		v, next, err := readUnderMemo(b, arm, sArm, bits, at, memo)
		if err != nil {
			return nil, 0, err
		}
		switch {
		case t.K == "bool":
			return bit == 1, next, nil
		case t.K == "option" && bit == 1:
			return map[string]any{"some": v}, next, nil
		case t.K == "option":
			return map[string]any{"none": nil}, next, nil
		case bit == 1:
			return map[string]any{"right": v}, next, nil
		}
		return map[string]any{"left": v}, next, nil
	}
	items := t.Items
	if t.K == "array" {
		items = make([]*Ty, t.N)
		for i := range items {
			items[i] = t.A
		}
	}
	vs, next, err := readFold(b, items, s, bits, at, memo)
	return vs, next, err
}

func readFold(b *budget, items []*Ty, s *sType, bits []byte, at int, memo map[*Ty]*sType) ([]any, int, error) {
	if len(items) == 1 {
		v, next, err := readUnderMemo(b, items[0], s, bits, at, memo)
		return []any{v}, next, err
	}
	if s == unitType {
		out := make([]any, len(items))
		for i, it := range items {
			v, next, err := readUnderMemo(b, it, s, bits, at, memo)
			if err != nil {
				return nil, 0, err
			}
			out[i], at = v, next
		}
		return out, at, nil
	}
	if s.k != '*' {
		return nil, 0, errors.New("the spend's type does not have the shape of the declared tuple")
	}
	p := 1
	for p < len(items) {
		p *= 2
	}
	h := len(items) - p/2
	a, mid, err := readFold(b, items[:h], s.a, bits, at, memo)
	if err != nil {
		return nil, 0, err
	}
	c, end, err := readFold(b, items[h:], s.b, bits, mid, memo)
	if err != nil {
		return nil, 0, err
	}
	return append(a, c...), end, nil
}

func matches(v any, branch []string) (bool, error) {
	for _, c := range branch {
		if isAbsent(v) {
			return false, errors.New(unitPart)
		}
		if b, ok := v.(bool); ok && (c == "true" || c == "false") && b == (c == "true") {
			v = nil
			continue
		}
		m, ok := v.(map[string]any)
		if !ok || len(m) != 1 {
			return false, nil
		}
		x, ok := m[c]
		if !ok {
			return false, nil
		}
		v = x
	}
	return true, nil
}

// Next is what a follower finds: the output that carries the next state and
// its slots, or why the next state is unknown.
type Next struct {
	Output  int
	Slots   map[string]string
	Unknown string
}

// FollowStack follows a spend: it reads the witness values, picks the path,
// builds the next slots, derives the next script and looks for it among
// outputs (each output's script, hex).
func FollowStack(d Descriptor, params, slots map[string]string, stack [][]byte, outputs []string) Next {
	leaf, reading, err := WalkStack(d, params, slots, stack)
	if err != nil {
		return Next{Unknown: "the walk failed: " + err.Error()}
	}
	var ps []path3
	for _, p := range d.v3.paths {
		if p.hasLeaf && p.leaf == leaf {
			ps = append(ps, p)
		}
	}
	var path *path3
	if len(ps) == 1 {
		path = &ps[0]
	} else {
		for i := range ps {
			v, ok := reading[ps[i].selectWitness]
			if !ok {
				return Next{Unknown: "the selecting witness " + ps[i].selectWitness + " was not reached"}
			}
			hit, err := matches(v, ps[i].selectBranch)
			if err != nil {
				return Next{Unknown: "the walk failed: " + err.Error()}
			}
			if hit {
				path = &ps[i]
				break
			}
		}
	}
	if path == nil {
		return Next{Unknown: "no path's select matches the spend"}
	}
	if !path.hasContinues {
		return Next{Unknown: "path " + path.name + " declares no continues"}
	}
	next := map[string]string{}
	for slot, how := range path.continues {
		if how == "same" {
			next[slot] = slots[slot]
			continue
		}
		w := strings.TrimPrefix(how, "witness:")
		v, ok := reading[w]
		if !ok {
			return Next{Unknown: "witness " + w + ", which continues names, was not reached by the spend"}
		}
		if holdsAbsent(v) {
			return Next{Unknown: "witness " + w + ": " + unitPart}
		}
		s, ok := v.(string)
		if !ok {
			return Next{Unknown: "witness " + w + "'s value is not a slot value"}
		}
		next[slot] = s
	}
	x, err := DeriveTree(d, params, next)
	if err != nil {
		return Next{Unknown: "the next state does not derive: " + err.Error()}
	}
	var hits []int
	for i, o := range outputs {
		if o == x.ScriptPubKey {
			hits = append(hits, i)
		}
	}
	switch len(hits) {
	case 1:
		return Next{Output: hits[0], Slots: next}
	case 0:
		return Next{Unknown: "no output carries the derived script"}
	}
	return Next{Unknown: "more than one output carries the derived script"}
}
