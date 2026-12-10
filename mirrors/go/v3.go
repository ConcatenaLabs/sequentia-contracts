package sequentiaaddress

// Descriptor version 3: a template carries each Simplicity program compiled.
// The reader decodes it (simplicity.go, written from the node's C library) and
// checks its root, the types of its witness nodes and its cost bound, and the
// rules on names, paths, signers, tapscript stacks and continues. Every check
// runs in the order the other readers run it, and every loop charges the
// reading's allowance by its trip count.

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

// The stated limits (docs/descriptor.md, Limits): the same in every reader.
const (
	MaxFileBytes     = 512 * 1024 // a file of any version
	MaxFileBytesV3   = 144 * 1024 // a version 3 file
	maxProgramsBytes = 64 * 1024
	maxWitnesses     = 256
	maxArray         = 256
	maxTapscript     = 80
	maxAnnex         = 100000
	maxWitnessData   = maxWitnessBits / 8
	maxControlBlock  = 33 + 32*128
	// maxWalkBits is the most bits a walk reads in all, each reached node's
	// bits counted once for every name that reads it: a spend may merge
	// witness nodes the template keeps apart (every witness node has one
	// commitment root, and consensus accepts it); honest reads total at most
	// 2^18 bits.
	maxWalkBits       = 1 << 21
	maxTypeLeaves     = 512
	maxTypeLevels     = 64
	oneKeyRoot        = "c1a71ea2b1ccb88c315419a16ab142eab3864976863ee3c23ccb6bcaeee546fa"
	signatureDefault  = "signature:bip341_default:"
	signatureSigAll   = "signature:sig_all_hash:"
	signatureOfSender = "spender:"
)

// Forms are the readable forms of a leaf.
var Forms = []string{"key-alone-tapscript", "key-alone-simplicity", "lock-time-then-key", "relative-lock-then-key"}

var bytesType = regexp.MustCompile(`^bytes<([1-9][0-9]{0,3})>$`)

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

// level runs one level of a recursive walk over a written type: a step, and
// for a type that holds parts a level on the gauge (64 at most).
func level[T any](bg *budget, t *Ty, f func() T) T {
	bg.step(1)
	if isContainer(t) {
		bg.enter()
		defer bg.leave()
	}
	return f()
}

// ParseType reads a witness type; no whitespace anywhere.
func ParseType(s string) (t *Ty, err error) {
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	return parseType(bg, s)
}

// parseType parses a type within a reading: each node a step, and each
// nested part a level on the gauge, refused past maxTypeLevels before it is
// entered.
func parseType(bg *budget, s string) (*Ty, error) {
	pos := 0
	bad := func() error {
		bg.step(len(s))
		return fmt.Errorf("type %q is not in the grammar", s)
	}
	eat := func(lit string) bool {
		if strings.HasPrefix(s[pos:], lit) {
			pos += len(lit)
			return true
		}
		return false
	}
	var ty func(depth int) (*Ty, error)
	ty = func(depth int) (*Ty, error) {
		bg.step(1)
		if depth > maxTypeLevels {
			bg.step(len(s))
			return nil, fmt.Errorf("type %q has more than %d levels, over the limit of %d", s, maxTypeLevels, maxTypeLevels)
		}
		bg.enter()
		defer bg.leave()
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
				return nil, bad()
			}
			b, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if !eat(">") {
				return nil, bad()
			}
			return &Ty{K: "either", A: a, B: b}, nil
		}
		if eat("Option<") {
			a, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if !eat(">") {
				return nil, bad()
			}
			return &Ty{K: "option", A: a}, nil
		}
		if eat("[") {
			a, err := ty(depth + 1)
			if err != nil {
				return nil, err
			}
			if !eat(";") {
				return nil, bad()
			}
			start := pos
			for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' && pos-start < 5 {
				pos++
			}
			digits := s[start:pos]
			if digits == "" || digits[0] == '0' || len(digits) > 4 {
				return nil, bad()
			}
			n, _ := strconv.Atoi(digits)
			if n > maxArray || !eat("]") {
				return nil, bad()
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
				return nil, bad()
			}
			return &Ty{K: "tuple", Items: items}, nil
		}
		return nil, bad()
	}
	t, err := ty(1)
	if err != nil {
		return nil, err
	}
	if pos != len(s) {
		return nil, bad()
	}
	if leafCount(bg, t) > maxTypeLeaves {
		bg.step(len(s))
		return nil, fmt.Errorf("type %q has more than %d leaves, over the limit of %d", s, maxTypeLeaves, maxTypeLeaves)
	}
	return t, nil
}

// leafCount is a type's leaf count: 1 for a word, bool, Pubkey, Signature
// and (); the sum of its elements' for a tuple of two or more; one more than
// its element's for the one-element tuple (T,); n times its element's for
// [T; n]; both arms' for Either; one more than its arm's for Option. Every
// wrapper costs a leaf, so nesting cannot multiply a reading's work without
// multiplying the count. The count stops, and the walk with it, at one past
// maxTypeLeaves.
func leafCount(bg *budget, t *Ty) int {
	const over = maxTypeLeaves + 1
	return level(bg, t, func() int {
		switch t.K {
		case "tuple":
			if len(t.Items) == 0 {
				return 1
			}
			if len(t.Items) == 1 {
				return min(1+leafCount(bg, t.Items[0]), over)
			}
			n := 0
			for _, x := range t.Items {
				if n = min(n+leafCount(bg, x), over); n >= over {
					break
				}
			}
			return n
		case "either":
			n := leafCount(bg, t.A)
			if n >= over {
				return over
			}
			return min(n+leafCount(bg, t.B), over)
		case "option":
			return min(1+leafCount(bg, t.A), over)
		case "array":
			return min(leafCount(bg, t.A)*t.N, over)
		}
		return 1
	})
}

// String writes the type in the grammar.
func (t *Ty) String() string { return tyText(newReading(), t) }

// tyText writes the type in the grammar, within a reading.
func tyText(bg *budget, t *Ty) string {
	return level(bg, t, func() string {
		switch t.K {
		case "word":
			return "u" + strconv.Itoa(t.N)
		case "bool", "Pubkey", "Signature":
			return t.K
		case "tuple":
			switch len(t.Items) {
			case 0:
				return "()"
			case 1:
				return "(" + tyText(bg, t.Items[0]) + ",)"
			}
			parts := make([]string, len(t.Items))
			for i, x := range t.Items {
				parts[i] = tyText(bg, x)
			}
			return "(" + strings.Join(parts, ",") + ")"
		case "either":
			return "Either<" + tyText(bg, t.A) + "," + tyText(bg, t.B) + ">"
		case "option":
			return "Option<" + tyText(bg, t.A) + ">"
		}
		return "[" + tyText(bg, t.A) + ";" + strconv.Itoa(t.N) + "]"
	})
}

func foldSplit(n int) int {
	p := 1
	for p < n {
		p *= 2
	}
	return n - p/2
}

// structure is a type's structure, as simplicity.go's types, in a reading
// of its own.
func structure(t *Ty) *sType { return structureOf(newReading(), t, nil) }

// structureOf is a type's structure within a reading: given a memo, each
// written node's structure is computed once.
func structureOf(bg *budget, t *Ty, memo map[*Ty]*sType) *sType {
	if s, ok := memo[t]; ok {
		return s
	}
	s := level(bg, t, func() *sType { return structureOnce(bg, t, memo) })
	if memo != nil {
		memo[t] = s
	}
	return s
}

func structureOnce(bg *budget, t *Ty, memo map[*Ty]*sType) *sType {
	var fold func(items []*sType) *sType
	fold = func(items []*sType) *sType {
		bg.step(1)
		if len(items) == 1 {
			return items[0]
		}
		h := foldSplit(len(items))
		return bg.ty('*', fold(items[:h]), fold(items[h:]))
	}
	// n copies of one structure: runs of equal length fold alike.
	done := map[int]*sType{}
	var foldSame func(one *sType, n int) *sType
	foldSame = func(one *sType, n int) *sType {
		bg.step(1)
		if n == 1 {
			return one
		}
		if s, ok := done[n]; ok {
			return s
		}
		h := foldSplit(n)
		s := bg.ty('*', foldSame(one, h), foldSame(one, n-h))
		done[n] = s
		return s
	}
	switch t.K {
	case "word":
		return wordType(bg, t.N)
	case "bool":
		return bg.ty('+', unitType, unitType)
	case "Pubkey":
		return wordType(bg, 256)
	case "Signature":
		return wordType(bg, 512)
	case "tuple":
		if len(t.Items) == 0 {
			return unitType
		}
		items := make([]*sType, len(t.Items))
		for i, x := range t.Items {
			items[i] = structureOf(bg, x, memo)
		}
		return fold(items)
	case "either":
		return bg.ty('+', structureOf(bg, t.A, memo), structureOf(bg, t.B, memo))
	case "option":
		return bg.ty('+', unitType, structureOf(bg, t.A, memo))
	}
	return foldSame(structureOf(bg, t.A, memo), t.N)
}

// StructureText is the structure of a type written out.
func StructureText(t *Ty) string {
	bg := newReading()
	return structureText(bg, structureOf(bg, t, nil))
}

// BitWidth is the bit width of a type's structure.
func BitWidth(t *Ty) uint64 { return bitWidth(structure(t)) }

func asInt(bg *budget, v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok || !isInt(bg, n) {
		return 0, false
	}
	x, err := n.Int64()
	return x, err == nil
}

// ValueBits reads a JSON value of a type into its bits, in Simplicity's
// compact encoding.
func ValueBits(t *Ty, v any) (out []byte, err error) {
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	return valueBits(bg, t, v)
}

func valueBits(bg *budget, t *Ty, v any) ([]byte, error) {
	var out []byte
	bad := func() error { return fmt.Errorf("a value is not of type %s", tyText(bg, t)) }
	var put func(t *Ty, x any) error
	put = func(t *Ty, x any) error {
		return level(bg, t, func() error {
			switch {
			case t.K == "word" && t.N <= 4:
				n, ok := asInt(bg, x)
				if !ok || n >= 1<<uint(t.N) {
					return bad()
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
					return bad()
				}
				b, err := unhex(bg, s, width)
				if err != nil {
					return bad()
				}
				bg.step(8 * len(b))
				for _, c := range b {
					for i := 7; i >= 0; i-- {
						out = append(out, c>>uint(i)&1)
					}
				}
			case t.K == "bool":
				b, ok := x.(bool)
				if !ok {
					return bad()
				}
				if b {
					out = append(out, 1)
				} else {
					out = append(out, 0)
				}
			case t.K == "tuple" && len(t.Items) == 0:
				if x != nil {
					return bad()
				}
			case t.K == "tuple" || t.K == "array":
				n := len(t.Items)
				if t.K == "array" {
					n = t.N
				}
				arr, ok := x.([]any)
				if !ok || len(arr) != n {
					return bad()
				}
				for i := range arr {
					it := t.A
					if t.K == "tuple" {
						it = t.Items[i]
					}
					if err := put(it, arr[i]); err != nil {
						return err
					}
				}
			default:
				m, ok := x.(map[string]any)
				if !ok || len(m) != 1 {
					return bad()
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
						return bad()
					}
				}
			}
			return nil
		})
	}
	if err := put(t, v); err != nil {
		return nil, err
	}
	return out, nil
}

// BitsValue reads bits back into the JSON value of a type, and the position
// after it.
func BitsValue(t *Ty, bits []byte, at int) (v any, next int, err error) {
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	return bitsValue(bg, t, bits, at)
}

func bitsValue(bg *budget, t *Ty, bits []byte, at int) (any, int, error) {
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
		bg.step(len(b))
		out := make([]byte, len(b)/8)
		for i := range out {
			for j := 0; j < 8; j++ {
				out[i] = out[i]<<1 | b[8*i+j]
			}
		}
		return hex.EncodeToString(out)
	}
	type got struct {
		v   any
		err error
	}
	var get func(t *Ty) (any, error)
	get = func(t *Ty) (any, error) {
		r := level(bg, t, func() got {
			v, err := getOne(bg, t, take, toHex, get)
			return got{v, err}
		})
		return r.v, r.err
	}
	v, err := get(t)
	return v, at, err
}

func getOne(bg *budget, t *Ty, take func(int) ([]byte, error), toHex func([]byte) string, get func(*Ty) (any, error)) (any, error) {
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
		n := len(t.Items)
		if t.K == "array" {
			n = t.N
		}
		if n == 0 {
			return nil, nil
		}
		out := make([]any, n)
		for i := range out {
			it := t.A
			if t.K == "tuple" {
				it = t.Items[i]
			}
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
	byParam       map[string]field
	bySlot        map[string]field
	tree          *tree3
	paths         []path3
}

func objFields(bg *budget, v any, p *at, required, optional []string) (map[string]any, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", p)
	}
	bg.step(len(o) + len(required))
	for _, k := range sortedKeys(bg, o) {
		if !contains(required, k) && !contains(optional, k) {
			return nil, fmt.Errorf("%s: unknown field %s", p, k)
		}
	}
	for _, k := range required {
		if _, ok := o[k]; !ok {
			return nil, fmt.Errorf("%s: missing field %s", p, k)
		}
	}
	return o, nil
}

func getStr(bg *budget, o map[string]any, k string, p *at) (string, error) {
	s, ok := o[k].(string)
	if !ok {
		return "", fmt.Errorf("%s.%s is not a string", p, k)
	}
	bg.step(len(s))
	return s, nil
}

func getList(o map[string]any, k string, p *at) ([]any, error) {
	l, ok := o[k].([]any)
	if !ok {
		return nil, fmt.Errorf("%s.%s is not an array", p, k)
	}
	return l, nil
}

func strList(bg *budget, l []any) ([]string, bool) {
	out := make([]string, len(l))
	for i, x := range l {
		bg.step(1)
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		bg.step(len(s))
		out[i] = s
	}
	return out, true
}

var b64Alphabet = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)

// b64DecodeStrict reads standard, padded base64, refusing any spelling but
// the one its bytes give; charged by its length twice (the decoding and the
// re-encoding it is compared with).
func b64DecodeStrict(bg *budget, s string) ([]byte, error) {
	bad := errors.New("program is not canonical base64")
	bg.step(2 * len(s))
	if len(s)%4 != 0 || !b64Alphabet.MatchString(s) {
		return nil, bad
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, bad
	}
	return b, nil
}

func readWitness3(bg *budget, v any, p *at, tapscript bool) (wit3, error) {
	var o map[string]any
	var err error
	if tapscript {
		o, err = objFields(bg, v, p, []string{"name", "source"}, []string{"type", "role", "label"})
	} else {
		o, err = objFields(bg, v, p, []string{"name", "type", "source"}, []string{"role", "label"})
	}
	if err != nil {
		return wit3{}, err
	}
	var w wit3
	if _, ok := o["label"]; ok {
		if _, err = getStr(bg, o, "label", p); err != nil {
			return w, err
		}
	}
	if w.name, err = getStr(bg, o, "name", p); err != nil {
		return w, err
	}
	if !tapscript {
		if w.ty, err = getStr(bg, o, "type", p); err != nil {
			return w, err
		}
		w.hasType = true
	}
	if w.source, err = getStr(bg, o, "source", p); err != nil {
		return w, err
	}
	if _, ok := o["type"]; ok && tapscript {
		if w.ty, err = getStr(bg, o, "type", p); err != nil {
			return w, err
		}
		w.hasType = true
	}
	if _, ok := o["role"]; ok {
		if w.role, err = getStr(bg, o, "role", p); err != nil {
			return w, err
		}
		w.hasRole = true
	}
	return w, nil
}

func readWitnesses3(bg *budget, o map[string]any, p *at, name string, tapscript bool) ([]wit3, error) {
	wl, err := getList(o, "witness", p)
	if err != nil {
		return nil, err
	}
	if len(wl) > maxWitnesses {
		return nil, fmt.Errorf("leaf %s declares %d witnesses, more than %d", name, len(wl), maxWitnesses)
	}
	wp := p.field("witness")
	wits := make([]wit3, 0, len(wl))
	for i, w := range wl {
		x, err := readWitness3(bg, w, wp.index(i), tapscript)
		if err != nil {
			return nil, err
		}
		wits = append(wits, x)
	}
	return wits, nil
}

func readNode3(bg *budget, v any, depth int, p *at) (*tree3, error) {
	bg.step(1)
	if depth > maxTreeDepth {
		return nil, fmt.Errorf("%s: the tree is deeper than %d", p, maxTreeDepth)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", p)
	}
	if _, ok := obj["branch"]; ok {
		if _, err := objFields(bg, v, p, []string{"branch"}, nil); err != nil {
			return nil, err
		}
		arr, ok := obj["branch"].([]any)
		bp := p.field("branch")
		if !ok || len(arr) != 2 {
			return nil, fmt.Errorf("%s is not an array of two nodes", bp)
		}
		a, err := readNode3(bg, arr[0], depth+1, bp.index(0))
		if err != nil {
			return nil, err
		}
		b, err := readNode3(bg, arr[1], depth+1, bp.index(1))
		if err != nil {
			return nil, err
		}
		return &tree3{branch: true, a: a, b: b}, nil
	}
	for _, k := range sortedKeys(bg, obj) {
		if !contains([]string{"leaf", "simplicity", "tapscript", "data", "witness"}, k) {
			return nil, fmt.Errorf("%s: unknown field %s", p, k)
		}
	}
	if _, ok := obj["leaf"]; !ok {
		return nil, fmt.Errorf("%s: missing field leaf", p)
	}
	var kinds []string
	for _, k := range []string{"simplicity", "tapscript", "data"} {
		if _, ok := obj[k]; ok {
			kinds = append(kinds, k)
		}
	}
	if len(kinds) != 1 {
		return nil, fmt.Errorf("%s: a leaf has exactly one of simplicity, tapscript and data", p)
	}
	name, ok := obj["leaf"].(string)
	if !ok {
		return nil, fmt.Errorf("%s.leaf is not a string", p)
	}
	bg.step(len(name))
	switch kinds[0] {
	case "simplicity":
		if _, err := objFields(bg, v, p, []string{"leaf", "simplicity"}, nil); err != nil {
			return nil, err
		}
		sp := p.field("simplicity")
		s, err := objFields(bg, obj["simplicity"], sp, []string{"program", "cmr", "max_cost_wu", "witness", "witness_nodes"},
			[]string{"source", "source_sha256", "compiler"})
		if err != nil {
			return nil, err
		}
		if src, ok := s["source"]; ok {
			ss, isStr := src.(string)
			if !isStr {
				return nil, fmt.Errorf("%s.source is not a string", sp)
			}
			bg.step(len(ss))
			if !sourceName.MatchString(ss) {
				return nil, fmt.Errorf("%s: source %q is not a file name of the form <name>.simf beside the descriptor", sp, ss)
			}
		}
		if _, ok := s["source_sha256"]; ok {
			h, err := getStr(bg, s, "source_sha256", sp)
			if err != nil {
				return nil, err
			}
			if _, err := unhex(bg, h, 32); err != nil {
				return nil, fmt.Errorf("%s.source_sha256: %v", sp, err)
			}
		}
		if c, ok := s["compiler"]; ok {
			co, err := objFields(bg, c, sp.field("compiler"), []string{"name", "version"}, nil)
			if err != nil {
				return nil, err
			}
			for _, k := range []string{"name", "version"} {
				if _, err := getStr(bg, co, k, sp); err != nil {
					return nil, err
				}
			}
		}
		prog, err := getStr(bg, s, "program", sp)
		if err != nil {
			return nil, err
		}
		// A program's text is checked against the limit before it is decoded.
		if len(prog) > (maxProgramBytes+2)/3*4 {
			return nil, fmt.Errorf("%s: the program is more than %d bytes, over the limit of %d", sp, maxProgramBytes, maxProgramBytes)
		}
		cmr, err := getStr(bg, s, "cmr", sp)
		if err != nil {
			return nil, err
		}
		if _, err := unhex(bg, cmr, 32); err != nil {
			return nil, fmt.Errorf("%s.cmr: %v", sp, err)
		}
		program, err := b64DecodeStrict(bg, prog)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", sp, err)
		}
		wits, err := readWitnesses3(bg, s, sp, name, false)
		if err != nil {
			return nil, err
		}
		nl, err := getList(s, "witness_nodes", sp)
		if err != nil {
			return nil, err
		}
		nodes, ok := strList(bg, nl)
		if !ok {
			return nil, fmt.Errorf("%s.witness_nodes holds a value that is not a name", sp)
		}
		maxCost, ok := asInt(bg, s["max_cost_wu"])
		if !ok {
			return nil, fmt.Errorf("%s.max_cost_wu is not an integer", sp)
		}
		return &tree3{leaf: &leaf3{kind: "simplicity", name: name, program: program, cmr: cmr, maxCostWU: maxCost,
			witness: wits, witnessNodes: nodes}}, nil
	case "tapscript":
		if _, err := objFields(bg, v, p, []string{"leaf", "tapscript", "witness"}, nil); err != nil {
			return nil, err
		}
		items, err := readItems(bg, obj["tapscript"], p.field("tapscript"))
		if err != nil {
			return nil, err
		}
		wits, err := readWitnesses3(bg, obj, p, name, true)
		if err != nil {
			return nil, err
		}
		return &tree3{leaf: &leaf3{kind: "tapscript", name: name, items: items, witness: wits}}, nil
	}
	if _, err := objFields(bg, v, p, []string{"leaf", "data"}, nil); err != nil {
		return nil, err
	}
	l, ok := obj["data"].([]any)
	if !ok {
		return nil, fmt.Errorf("%s.data is not an array", p)
	}
	values, ok := strList(bg, l)
	if !ok {
		return nil, fmt.Errorf("%s.data holds a value that is not a name", p)
	}
	return &tree3{leaf: &leaf3{kind: "data", name: name, values: values}}, nil
}

func readPath3(bg *budget, v any, p *at) (path3, error) {
	var x path3
	o, err := objFields(bg, v, p, []string{"name", "who", "effect"}, []string{"leaf", "select", "signer", "continues"})
	if err != nil {
		return x, err
	}
	if sv, ok := o["select"]; ok {
		sp := p.field("select")
		s, err := objFields(bg, sv, sp, []string{"witness", "branch"}, nil)
		if err != nil {
			return x, err
		}
		bl, err := getList(s, "branch", sp)
		if err != nil {
			return x, err
		}
		branch, ok := strList(bg, bl)
		if !ok {
			return x, fmt.Errorf("%s.branch holds a value that is not a constructor", sp)
		}
		if x.selectWitness, err = getStr(bg, s, "witness", sp); err != nil {
			return x, err
		}
		x.selectBranch, x.hasSelect = branch, true
	}
	if cv, ok := o["continues"]; ok {
		cp := p.field("continues")
		c, err := objFields(bg, cv, cp, []string{"slots"}, nil)
		if err != nil {
			return x, err
		}
		slots, ok := c["slots"].(map[string]any)
		if !ok {
			return x, fmt.Errorf("%s.slots is not an object", cp)
		}
		x.continues = map[string]string{}
		for _, k := range sortedKeys(bg, slots) {
			s, ok := slots[k].(string)
			if !ok {
				return x, fmt.Errorf("%s.slots.%s is not a string", cp, k)
			}
			bg.step(len(s))
			x.continues[k] = s
		}
		x.hasContinues = true
	}
	for _, k := range []string{"name", "who", "effect"} {
		if _, err := getStr(bg, o, k, p); err != nil {
			return x, err
		}
	}
	x.name = str(o, "name")
	if _, ok := o["leaf"]; ok {
		if x.leaf, err = getStr(bg, o, "leaf", p); err != nil {
			return x, err
		}
		x.hasLeaf = true
	}
	if _, ok := o["signer"]; ok {
		if x.signer, err = getStr(bg, o, "signer", p); err != nil {
			return x, err
		}
		x.hasSigner = true
	}
	return x, nil
}

func leaves3(bg *budget, t *tree3) []*leaf3 {
	bg.step(1)
	if t.branch {
		return append(leaves3(bg, t.a), leaves3(bg, t.b)...)
	}
	return []*leaf3{t.leaf}
}

// model3 is the version 2 model of a version 3 tree: what an instance's
// output is derived from.
func model3(bg *budget, t map[string]any, tree *tree3) *model {
	kp, has := t["key_path"]
	kps, _ := kp.(string)
	m := &model{internalKey: str(t, "internal_key"), keyPath: kps, hasKeyPath: has,
		params: fields(bg, t["params"]), slots: fields(bg, t["slots"])}
	var conv func(n *tree3) *node
	conv = func(n *tree3) *node {
		bg.step(1)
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
	m.paths = paths(bg, t["paths"])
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

func checkName3(bg *budget, s, what string) error {
	bg.step(1 + min(len(s), 65))
	if !nameOK(s) {
		bg.step(len(s))
		return fmt.Errorf("%s name %q is not 1 to 64 of A-Z a-z 0-9 _ -", what, s)
	}
	return nil
}

func fromInstance(src string) bool {
	return strings.HasPrefix(src, "param:") || strings.HasPrefix(src, "slot:")
}

// parseV3 reads and checks a version 3 descriptor, decoded as JSON, within the
// reading its file was read in.
func parseV3(bg *budget, raw []byte, top map[string]any) (Descriptor, error) {
	var d Descriptor
	d.Version = 3
	if _, err := objFields(bg, top, atRoot("descriptor"), []string{"descriptor", "template", "template_hash", "chains"}, []string{"measured"}); err != nil {
		return d, err
	}
	tp := atRoot("template")
	t, err := objFields(bg, top["template"], tp,
		[]string{"name", "version", "summary", "internal_key", "params", "slots", "budget", "tree", "paths"},
		[]string{"key_path"})
	if err != nil {
		return d, err
	}
	if err := checkASCII(bg, t, tp); err != nil {
		return d, err
	}
	for _, k := range []string{"name", "summary", "internal_key"} {
		if _, err := getStr(bg, t, k, tp); err != nil {
			return d, err
		}
	}
	if _, ok := t["key_path"]; ok {
		if _, err := getStr(bg, t, "key_path", tp); err != nil {
			return d, err
		}
	}
	if _, ok := asInt(bg, t["version"]); !ok {
		return d, errors.New("template.version is not an integer")
	}
	if err := checkShape(bg, top["chains"], descriptorShape(templateV2)["chains"], atRoot("chains")); err != nil {
		return d, err
	}
	b, err := objFields(bg, t["budget"], tp.field("budget"), []string{"per_witness_byte", "offset", "max"}, nil)
	if err != nil {
		return d, err
	}
	for _, k := range []string{"per_witness_byte", "offset", "max"} {
		if _, ok := asInt(bg, b[k]); !ok {
			return d, fmt.Errorf("template.budget.%s is not an integer", k)
		}
	}
	for _, group := range []string{"params", "slots"} {
		l, err := getList(t, group, tp)
		if err != nil {
			return d, err
		}
		gp := tp.field(group)
		for i, p := range l {
			if err := checkShape(bg, p, paramShape, gp.index(i)); err != nil {
				return d, err
			}
		}
	}
	tree, err := readNode3(bg, t["tree"], 0, tp.field("tree"))
	if err != nil {
		return d, err
	}
	pl, err := getList(t, "paths", tp)
	if err != nil {
		return d, err
	}
	var ps []path3
	pp := tp.field("paths")
	for i, p := range pl {
		x, err := readPath3(bg, p, pp.index(i))
		if err != nil {
			return d, err
		}
		ps = append(ps, x)
	}
	h, tmpl, err := templateHashOf(bg, raw)
	if err != nil {
		return d, err
	}
	if h != top["template_hash"] {
		return d, errors.New("template_hash does not match the template")
	}
	if d.Chains, err = readChains(bg, top); err != nil {
		return d, err
	}
	m := model3(bg, t, tree)
	if err := m.check(bg); err != nil {
		return d, err
	}
	if got := fmt.Sprint(asIntOr(bg, b["per_witness_byte"]), asIntOr(bg, b["offset"]), asIntOr(bg, b["max"])); got != "4 50 4000050" {
		return d, fmt.Errorf("budget %s is not the rule a Sequentia node applies", got)
	}
	x := &desc3{params: m.params, slots: m.slots, tree: tree, paths: ps,
		byParam: map[string]field{}, bySlot: map[string]field{}}
	for _, p := range m.params {
		bg.step(1)
		x.byParam[p.name] = p
	}
	for _, p := range m.slots {
		bg.step(1)
		x.bySlot[p.name] = p
	}
	if err := x.check(bg); err != nil {
		return d, err
	}
	d.Template, d.TemplateHash, d.model, d.template, d.v3 = tmpl, h, m, t, x
	return d, nil
}

func asIntOr(bg *budget, v any) int64 {
	x, _ := asInt(bg, v)
	return x
}

func (x *desc3) check(bg *budget) error {
	ls := leaves3(bg, x.tree)
	// The programs together, before any is decoded.
	together := 0
	for _, l := range ls {
		together += len(l.program)
	}
	if together > maxProgramsBytes {
		return fmt.Errorf("the programs are %d bytes together, more than the limit of %d", together, maxProgramsBytes)
	}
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
		if err := checkName3(bg, a.n, a.what); err != nil {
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
		byName := map[string]*wit3{}
		for i := range l.witness {
			bg.step(1)
			byName[l.witness[i].name] = &l.witness[i]
		}
		here := map[string]bool{}
		for _, w := range l.witness {
			bg.step(1)
			if err := checkName3(bg, w.name, "witness"); err != nil {
				return err
			}
			if here[w.name] {
				return fmt.Errorf("leaf %s: witness %s is named twice", l.name, w.name)
			}
			here[w.name] = true
			if w.hasRole && !contains(roles, w.role) {
				return fmt.Errorf("leaf %s: witness %s: role %s is not allowed", l.name, w.name, w.role)
			}
			if err := x.checkSource(bg, l.name, w, byName, tap); err != nil {
				return err
			}
			if !fromInstance(w.source) && names[w.name] {
				return fmt.Errorf("leaf %s: witness %s is a name of the template", l.name, w.name)
			}
			bg.step(len(w.ty) + len(w.source))
			key := fmt.Sprintf("%v|%s|%s", w.hasType, w.ty, w.source)
			if prev, ok := seen[w.name]; ok && prev != key {
				return fmt.Errorf("witness %s differs between leaves in type or source", w.name)
			}
			seen[w.name] = key
		}
		if tap {
			pushed := map[string]bool{}
			for i := 0; i+1 < len(l.items); i++ {
				bg.step(1)
				a, b := l.items[i], l.items[i+1]
				if a.k == "push" && b.k == "bytes" && len(b.b) > 0 && (b.b[0] == 0xac || b.b[0] == 0xad || b.b[0] == 0xba) {
					pushed[a.p] = true
				}
			}
			for _, w := range l.witness {
				bg.step(1)
				k, ok := strings.CutPrefix(w.source, signatureDefault)
				if ok && !pushed[k] {
					return fmt.Errorf("leaf %s: witness %s: %s is not pushed right before a signature opcode", l.name, w.name, k)
				}
			}
		}
	}
	for _, l := range ls {
		if l.kind == "simplicity" {
			if err := checkProgram3(bg, l); err != nil {
				return fmt.Errorf("leaf %s: %v", l.name, err)
			}
		}
	}
	byLeaf := map[string][]path3{}
	var order []string
	for _, p := range x.paths {
		bg.step(1)
		if p.hasLeaf {
			if _, ok := byLeaf[p.leaf]; !ok {
				order = append(order, p.leaf)
			}
			byLeaf[p.leaf] = append(byLeaf[p.leaf], p)
		} else if p.hasSelect || p.hasSigner || p.hasContinues {
			return fmt.Errorf("path %s: the key path has no select, signer or continues", p.name)
		}
	}
	leafOf := map[string]*leaf3{}
	for _, l := range ls {
		bg.step(1)
		leafOf[l.name] = l
	}
	for _, lname := range order {
		l := leafOf[lname]
		byName := map[string]*wit3{}
		for i := range l.witness {
			bg.step(1)
			byName[l.witness[i].name] = &l.witness[i]
		}
		ps := byLeaf[lname]
		if err := checkSelects(bg, lname, ps, byName); err != nil {
			return err
		}
		for _, p := range ps {
			bg.step(1)
			if p.hasSigner {
				if err := checkSigner(bg, p, l.kind, byName); err != nil {
					return err
				}
			}
			if p.hasContinues {
				if err := x.checkContinues(bg, p, byName); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (x *desc3) checkSource(bg *budget, lname string, w wit3, wits map[string]*wit3, tap bool) error {
	bad := func(why string) error { return fmt.Errorf("leaf %s: witness %s: %s", lname, w.name, why) }
	src := w.source
	if tap {
		if k, ok := strings.CutPrefix(src, signatureDefault); ok {
			if w.hasType {
				return bad("a signature item has no type")
			}
			if p, ok := x.byParam[k]; !ok || p.ty != "Pubkey" {
				return bad(k + " is no Pubkey parameter")
			}
			return nil
		}
		if src == "spender" {
			m := bytesType.FindStringSubmatch(w.ty)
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
	ty, err := parseType(bg, w.ty)
	if err != nil {
		return fmt.Errorf("leaf %s: witness %s: %v", lname, w.name, err)
	}
	if w.role == "pubkey" && ty.K != "Pubkey" {
		return bad("a pubkey is of type Pubkey")
	}
	if w.role == "sequence" && !(ty.K == "word" && ty.N == 32) {
		return bad("a sequence is of type u32")
	}
	for _, g := range []struct {
		prefix, kind string
		group        map[string]field
	}{{"param:", "parameter", x.byParam}, {"slot:", "slot", x.bySlot}} {
		n, ok := strings.CutPrefix(src, g.prefix)
		if !ok {
			continue
		}
		f, ok := g.group[n]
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
	if rest, ok := strings.CutPrefix(src, signatureSigAll); ok {
		if ty.K != "Signature" {
			return bad("a signature is of type Signature, by a Pubkey parameter")
		}
		if k, ok := strings.CutPrefix(rest, signatureOfSender); ok {
			if o, ok := wits[k]; ok && o.source == "spender" && o.ty == "Pubkey" {
				return nil
			}
			return bad(k + " is no spender witness of type Pubkey")
		}
		p, ok := x.byParam[rest]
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

// limitRefusal says whether an error is a refusal by a stated limit, said as
// it is rather than as a program that does not decode.
func limitRefusal(err error) bool {
	m := err.Error()
	return strings.Contains(m, "over the limit") || strings.Contains(m, "more than the limit")
}

// checkProgram3 checks a leaf's program within the descriptor's reading, in
// the order the format gives: decode (refusing a type too deep or a witness
// too wide), the root, the witness nodes' written leaves in all, the types,
// and only then the cost.
func checkProgram3(bg *budget, l *leaf3) error {
	nodes, err := decodeProgramB(bg, l.program, false)
	if err != nil {
		if limitRefusal(err) {
			return err
		}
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
		bg.step(1)
		declared[w.name] = w
	}
	type written struct {
		ty     *Ty
		leaves int
		s      *sType
	}
	types := map[string]*written{}
	total := 0
	for i, n := range l.witnessNodes {
		bg.step(1)
		w, ok := declared[n]
		if !ok {
			return fmt.Errorf("witness_nodes[%d] names %s, which is no declared witness", i, n)
		}
		if _, ok := types[n]; !ok {
			ty, err := parseType(bg, w.ty)
			if err != nil {
				return err
			}
			types[n] = &written{ty: ty, leaves: leafCount(bg, ty)}
		}
		total += types[n].leaves
		if total > maxTypeLeaves {
			return fmt.Errorf("the leaf's witness nodes have more than %d leaves in all, over the limit of %d", maxTypeLeaves, maxTypeLeaves)
		}
	}
	for i, n := range l.witnessNodes {
		bg.step(1)
		w := types[n]
		if w.s == nil {
			w.s = structureOf(bg, w.ty, nil)
		}
		if w.s != wnodes[i].target {
			return fmt.Errorf("witness node %d (%s) is of type %s, not the structure of %s", i, n, structureBrief(bg, wnodes[i].target), declared[n].ty)
		}
	}
	named := map[string]bool{}
	for _, n := range l.witnessNodes {
		bg.step(1)
		named[n] = true
	}
	for _, w := range l.witness {
		bg.step(1)
		if !fromInstance(w.source) && !named[w.name] {
			return fmt.Errorf("witness %s is declared and names no witness node", w.name)
		}
	}
	cp, err := costProgramB(bg, nodes)
	if err != nil {
		return err
	}
	wu := int64((costMilli(bg, cp) + 999) / 1000)
	if wu != l.maxCostWU {
		return fmt.Errorf("max_cost_wu is %d, the program's cost bound is %d", l.maxCostWU, wu)
	}
	return nil
}

func selectStep(t *Ty, c string) *Ty {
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

func partitions(bg *budget, t *Ty, prefixes [][]string) bool {
	bg.step(max(len(prefixes), 1))
	bg.enter()
	defer bg.leave()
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
		next := selectStep(t, c)
		if next == nil || len(tails) == 0 || !partitions(bg, next, tails) {
			return false
		}
	}
	return true
}

// checkSelects checks a leaf's paths' selects; the selecting witness's type is
// read once, whatever the number of paths.
func checkSelects(bg *budget, lname string, ps []path3, wits map[string]*wit3) error {
	if len(ps) == 1 {
		if ps[0].hasSelect {
			return fmt.Errorf("path %s: select is refused on a path whose leaf has one path", ps[0].name)
		}
		return nil
	}
	witness := ""
	var wtype *Ty
	for _, p := range ps {
		bg.step(1)
		if !p.hasSelect {
			return fmt.Errorf("path %s: select is required, since leaf %s has more than one path", p.name, lname)
		}
		w, ok := wits[p.selectWitness]
		if !ok || w.source != "spender" || !w.hasType {
			return fmt.Errorf("path %s: select names %s, which is no spender witness of leaf %s", p.name, p.selectWitness, lname)
		}
		if wtype == nil {
			t, err := parseType(bg, w.ty)
			if err != nil {
				return err
			}
			witness, wtype = p.selectWitness, t
		} else if witness != p.selectWitness {
			return fmt.Errorf("leaf %s: its paths select by more than one witness (%s, %s)", lname, witness, p.selectWitness)
		}
		cur := wtype
		for _, c := range p.selectBranch {
			bg.step(1)
			next := selectStep(cur, c)
			if next == nil {
				return fmt.Errorf("path %s: select step %s does not apply to type %s", p.name, c, tyText(bg, cur))
			}
			cur = next
		}
	}
	var prefixes [][]string
	for _, p := range ps {
		prefixes = append(prefixes, p.selectBranch)
	}
	if !partitions(bg, wtype, prefixes) {
		return fmt.Errorf("leaf %s: the paths' selects do not partition the type of %s: some value matches none or two", lname, witness)
	}
	return nil
}

func checkSigner(bg *budget, p path3, kind string, wits map[string]*wit3) error {
	w, ok := wits[p.signer]
	if !ok {
		return fmt.Errorf("path %s: signer %s names no witness of its leaf", p.name, p.signer)
	}
	if kind == "simplicity" {
		rest, ok := strings.CutPrefix(w.source, signatureSigAll)
		if !ok {
			return fmt.Errorf("path %s: signer %s is not a signature witness (signature:sig_all_hash:...)", p.name, p.signer)
		}
		if key, ok := strings.CutPrefix(rest, signatureOfSender); ok {
			if k, ok := wits[key]; !ok || k.source != "spender" || k.ty != "Pubkey" {
				return fmt.Errorf("path %s: signer %s: %s is no spender witness of type Pubkey", p.name, p.signer, key)
			}
		}
		return nil
	}
	if !strings.HasPrefix(w.source, signatureDefault) {
		return fmt.Errorf("path %s: signer %s is not a signature item (signature:bip341_default:...)", p.name, p.signer)
	}
	return nil
}

func (x *desc3) checkContinues(bg *budget, p path3, wits map[string]*wit3) error {
	bg.step(len(x.slots) + len(p.continues))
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
	// A type the grammar refuses is not the slot's; a refusal by the allowance
	// or the gauge is a panic, and stops the reading.
	parsed := func(text string) *Ty {
		t, err := parseType(bg, text)
		if err != nil {
			return nil
		}
		return t
	}
	for _, slot := range got {
		bg.step(1)
		how := p.continues[slot]
		if how == "same" {
			continue
		}
		w, ok := strings.CutPrefix(how, "witness:")
		if !ok {
			return fmt.Errorf("path %s: continues %s: %s is not same or witness:W", p.name, slot, how)
		}
		decl, ok := wits[w]
		if !ok {
			return fmt.Errorf("path %s: continues %s: %s is no witness of its leaf", p.name, slot, w)
		}
		sty := x.bySlot[slot].ty
		same := decl.ty == sty
		if !same && decl.hasType {
			a, b := parsed(decl.ty), parsed(sty)
			same = a != nil && b != nil && tyText(bg, a) == tyText(bg, b)
		}
		if !same {
			return fmt.Errorf("path %s: continues %s: witness %s is of type %s, not the slot's %s", p.name, slot, w, decl.ty, sty)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// The forms a wallet reads.

// ReadableForm is the form a leaf is read in, or "" when it is unreadable.
// values, when not nil, are the instance's parameter values.
func ReadableForm(d Descriptor, leaf string, values map[string]string) (form string) {
	x := d.v3
	if x == nil {
		return ""
	}
	bg := newReading()
	defer bg.finish()
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(limitPanic); !ok {
				panic(r)
			}
			form = ""
		}
	}()
	isKey := func(k string) bool {
		p, ok := x.byParam[k]
		return ok && p.ty == "Pubkey" && p.role == "pubkey"
	}
	var l *leaf3
	for _, c := range leaves3(bg, x.tree) {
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
			p, ok := x.byParam[it[0].p]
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
			bg.step(1)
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

func compactLen(n int) int {
	switch {
	case n < 0xfd:
		return 1
	case n <= 0xffff:
		return 3
	case n <= 0xffffffff:
		return 5
	}
	return 9
}

// StackSize is the size of a witness stack as consensus serializes it.
func StackSize(items [][]byte) int {
	n := compactLen(len(items))
	for _, i := range items {
		n += compactLen(len(i)) + len(i)
	}
	return n
}

func earned(size int) uint64 { return uint64(min(4*size+50, 4000050)) }

// StackBudget is the budget a stack earns: min(4 × size + 50, 4,000,050).
func StackBudget(items [][]byte) uint64 { return earned(StackSize(items)) }

// annexLen is the length of the annex a stack of items of these sizes needs,
// worked out from the sizes alone: 0 when it needs none.
func annexLen(bg *budget, sizes []int, costWU uint64) (int, error) {
	bg.step(len(sizes))
	base := compactLen(len(sizes))
	for _, s := range sizes {
		base += compactLen(s) + s
	}
	if earned(base) >= costWU {
		return 0, nil
	}
	growth := compactLen(len(sizes)+1) - compactLen(len(sizes))
	covers := func(n int) bool { return earned(base+growth+compactLen(n)+n) >= costWU }
	if !covers(maxAnnex) {
		return 0, fmt.Errorf("a cost of %d weight units needs an annex longer than %d bytes", costWU, maxAnnex)
	}
	need := 0
	if costWU > 50 {
		need = int((costWU - 50 + 3) / 4)
	}
	n := min(max(need-base-growth-9, 1), maxAnnex)
	for n > 1 && covers(n-1) {
		bg.step(1)
		n--
	}
	for !covers(n) && n < maxAnnex {
		bg.step(1)
		n++
	}
	bg.step(n)
	return n, nil
}

// AnnexFor is nil when the stack covers the cost, else the smallest annex
// (0x50, then zeros) that does, its length worked out from the sizes alone.
func AnnexFor(items [][]byte, costWU uint64) (annex []byte, err error) {
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	sizes := make([]int, len(items))
	for i, it := range items {
		bg.step(1)
		sizes[i] = len(it)
	}
	n, err := annexLen(bg, sizes, costWU)
	if err != nil || n == 0 {
		return nil, err
	}
	annex = make([]byte, n)
	annex[0] = 0x50
	return annex, nil
}

// checkStack checks the sizes of a Simplicity spend's stack items before
// anything loops over them: exactly four (witness data, pruned program, root,
// control block), or five when the fifth is an annex (0x50 first).
func checkStack(stack [][]byte) error {
	if !(len(stack) == 4 || len(stack) == 5 && len(stack[4]) > 0 && stack[4][0] == 0x50) {
		return errors.New("the spend's stack is not a Simplicity spend's")
	}
	if len(stack) == 5 && len(stack[4]) > maxAnnex {
		return fmt.Errorf("the spend's annex is %d bytes, more than the limit of %d", len(stack[4]), maxAnnex)
	}
	if len(stack[0]) > maxWitnessData {
		return fmt.Errorf("the spend's witness data is %d bytes, more than the limit of %d", len(stack[0]), maxWitnessData)
	}
	if len(stack[1]) > maxProgramBytes {
		return fmt.Errorf("the program is %d bytes, more than the limit of %d", len(stack[1]), maxProgramBytes)
	}
	if len(stack[2]) != 32 {
		return fmt.Errorf("the spend's root is %d bytes, not 32", len(stack[2]))
	}
	if c := len(stack[3]); c > maxControlBlock || c < 33 || (c-33)%32 != 0 {
		return fmt.Errorf("the spend's control block is %d bytes, not 33 and 32 per level up to %d", c, maxControlBlock)
	}
	return nil
}

// decodeOr decodes a program, a refusal said with prefix; a refusal by the
// allowance or the gauge is a panic, and said as it is.
func decodeOr(bg *budget, prefix string, program []byte, spend bool) ([]*sNode, error) {
	nodes, err := decodeProgramB(bg, program, spend)
	if err != nil {
		return nil, fmt.Errorf("%s%v", prefix, err)
	}
	return nodes, nil
}

// PrunedCost is a spend's pruned program's cost bound, from its types alone,
// in milli weight units; its witness data is then read, and must be the
// program's.
func PrunedCost(witness, program []byte) (cost uint64, err error) {
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	if len(witness) > maxWitnessData {
		return 0, fmt.Errorf("the spend's witness data is %d bytes, more than the limit of %d", len(witness), maxWitnessData)
	}
	nodes, err := decodeOr(bg, "the pruned program does not decode: ", program, true)
	if err != nil {
		return 0, err
	}
	cost = costMilli(bg, nodes)
	if err := readWitness(bg, nodes, witness); err != nil {
		return 0, fmt.Errorf("the pruned program does not decode: %v", err)
	}
	return cost, nil
}

// ---------------------------------------------------------------------------
// Reading and following a spent state.

// WalkStack reads a spend of an instance: stack is the input's witness stack,
// witness values, pruned program, root and control block, then an annex if
// any. It returns the leaf's name and each reached witness's value.
func WalkStack(d Descriptor, params, slots map[string]string, stack [][]byte) (leaf string, values map[string]any, err error) {
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	return walkStack(bg, d, params, slots, stack)
}

func walkStack(bg *budget, d Descriptor, params, slots map[string]string, stack [][]byte) (string, map[string]any, error) {
	if err := checkStack(stack); err != nil {
		return "", nil, err
	}
	if d.v3 == nil {
		return "", nil, errors.New("the descriptor is not of version 3, so it has no Simplicity program to read a spend by")
	}
	x, err := deriveTree(bg, d, params, slots)
	if err != nil {
		return "", nil, err
	}
	// The root and the control block, hexed once each and compared per leaf.
	bg.step(len(stack[2]) + len(stack[3]))
	rootHex, controlHex := hex.EncodeToString(stack[2]), hex.EncodeToString(stack[3])
	for _, l := range leaves3(bg, d.v3.tree) {
		bg.step(1)
		if l.kind != "simplicity" {
			continue
		}
		bg.step(len(controlHex) + len(rootHex))
		if x.Leaves[l.name].ControlBlock == controlHex && rootHex == l.cmr {
			r, err := walkLeaf(bg, l, stack[0], stack[1], stack[:4])
			return l.name, r, err
		}
	}
	return "", nil, errors.New("the spend's leaf is not a Simplicity leaf of the instance")
}

// walkLeaf reads a spend with the cheap checks first: the pruned program is
// decoded without its witness data, its root compared with the leaf's, its
// positions walked against the template's, each reached witness node's type
// checked against the written one, and (given the stack) its cost checked
// against what the largest annex buys, all before a single value is read.
func walkLeaf(bg *budget, l *leaf3, witness, program []byte, stack [][]byte) (map[string]any, error) {
	template, err := decodeOr(bg, "the template's program does not decode: ", l.program, false)
	if err != nil {
		return nil, err
	}
	pruned, err := decodeOr(bg, "the pruned program does not decode: ", program, true)
	if err != nil {
		return nil, err
	}
	bg.step(64)
	if r := programRoot(pruned); r != l.cmr {
		return nil, fmt.Errorf("the pruned program's root is %s, not the leaf's cmr %s", r, l.cmr)
	}
	reached, err := walkPrograms(bg, template, pruned)
	if err != nil {
		return nil, err
	}
	declared := map[string]wit3{}
	for _, w := range l.witness {
		bg.step(1)
		declared[w.name] = w
	}
	type written struct {
		ty   *Ty
		memo map[*Ty]*sType
	}
	types := map[string]written{}
	keys := sortedInts(reached)
	for _, k := range keys {
		bg.step(1)
		name := l.witnessNodes[k]
		if _, ok := types[name]; !ok {
			ty, err := parseType(bg, declared[name].ty)
			if err != nil {
				return nil, err
			}
			types[name] = written{ty, map[*Ty]*sType{}}
		}
	}
	for _, k := range keys {
		name := l.witnessNodes[k]
		w := types[name]
		for _, n := range reached[k] {
			bg.step(1)
			if !narrows(bg, n.target, structureOf(bg, w.ty, w.memo)) {
				return nil, fmt.Errorf("witness %s is of type %s in the spend, which does not narrow the structure of %s", name, structureBrief(bg, n.target), declared[name].ty)
			}
		}
	}
	var readBits uint64
	for _, k := range keys {
		for _, n := range reached[k] {
			bg.step(1)
			readBits += bitWidth(n.target)
		}
	}
	if readBits > maxWalkBits {
		return nil, fmt.Errorf("the walk reads %d bits, each node once for every name that reads it, more than the limit of %d", readBits, maxWalkBits)
	}
	if stack != nil {
		cost := (costMilli(bg, pruned) + 999) / 1000
		sizes := make([]int, len(stack))
		for i, s := range stack {
			sizes[i] = len(s)
		}
		if _, err := annexLen(bg, sizes, cost); err != nil {
			return nil, fmt.Errorf("the spend's pruned cost, %d weight units, is more than its stack and an annex of %d bytes buy, over the limit", cost, maxAnnex)
		}
	}
	if err := readWitness(bg, pruned, witness); err != nil {
		return nil, fmt.Errorf("the pruned program does not decode: %v", err)
	}
	out := map[string]any{}
	for _, k := range keys {
		name := l.witnessNodes[k]
		w := types[name]
		for _, n := range reached[k] {
			bg.step(1)
			v, at, err := readUnderMemo(bg, w.ty, n.target, n.value, 0, w.memo)
			if err != nil {
				return nil, err
			}
			if at != len(n.value) {
				return nil, fmt.Errorf("witness %s's value is not of its type's width", name)
			}
			if prev, ok := out[name]; ok {
				joined, ok := join(bg, prev, v)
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

// holdsAbsent is a walk over a value of a written type's shape (64 levels
// at most).
func holdsAbsent(bg *budget, v any) bool {
	bg.step(1)
	bg.enter()
	defer bg.leave()
	if isAbsent(v) {
		return true
	}
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if holdsAbsent(bg, e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if holdsAbsent(bg, e) {
				return true
			}
		}
	}
	return false
}

// join joins two readings of one name: a part one does not carry is taken
// from the other; false when they disagree on a part both carry. A walk over
// two values of one written type's shape.
func join(bg *budget, a, b any) (any, bool) {
	bg.step(1)
	bg.enter()
	defer bg.leave()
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
			p, ok := join(bg, x[i], y[i])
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
			p, ok := join(bg, xv, yv)
			if !ok {
				return nil, false
			}
			return map[string]any{k: p}, true
		}
	}
	if s, ok := a.(string); ok {
		bg.step(len(s))
	}
	if reflect.DeepEqual(a, b) {
		return a, true
	}
	return nil, false
}

// narrows says whether a spend's type s narrows a declared structure t:
// equal; unit in the spend; unit in the declaration, whatever the spend's; or
// both sums, or both products, part by part.
func narrows(bg *budget, s, t *sType) bool {
	// Each pair of parts is looked at once: the types are shared, and walking
	// them as trees could take time exponential in their size.
	type pair struct{ a, b *sType }
	seen := map[pair]bool{}
	stack := []pair{{s, t}}
	for len(stack) > 0 {
		bg.step(1)
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if p.a == p.b || p.a.k == '1' || p.b.k == '1' || seen[p] {
			continue
		}
		seen[p] = true
		if p.a.k != p.b.k {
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
func skipBits(bg *budget, s *sType, bits []byte, at int) (int, error) {
	stack := []*sType{s}
	for len(stack) > 0 {
		bg.step(1)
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
	bg := newReading()
	defer bg.finish()
	defer guard(&err)
	memo := map[*Ty]*sType{}
	structureOf(bg, t, memo)
	return readUnderMemo(bg, t, s, bits, at, memo)
}

// readUnderMemo computes each written node's structure once per reading.
func readUnderMemo(bg *budget, t *Ty, s *sType, bits []byte, at int, memo map[*Ty]*sType) (any, int, error) {
	// The structure first (a memo hit once the reading has built it), so the
	// two walks do not both count this level.
	ts := structureOf(bg, t, memo)
	type result struct {
		v    any
		next int
		err  error
	}
	r := level(bg, t, func() result {
		v, next, err := readUnderOne(bg, t, ts, s, bits, at, memo)
		return result{v, next, err}
	})
	return r.v, r.next, r.err
}

func readUnderOne(bg *budget, t *Ty, ts, s *sType, bits []byte, at int, memo map[*Ty]*sType) (any, int, error) {
	if ts.k == '1' {
		next, err := skipBits(bg, s, bits, at)
		return nil, next, err
	}
	if s.k == '1' {
		return absent(), at, nil
	}
	switch t.K {
	case "word", "Pubkey", "Signature":
		if s == ts {
			w := int(bitWidth(s))
			if at+w > len(bits) {
				return nil, 0, errors.New("the bits run out")
			}
			v, _, err := bitsValue(bg, t, bits[at:at+w], 0)
			return v, at + w, err
		}
		next, err := skipBits(bg, s, bits, at)
		return absent(), next, err
	case "bool", "either", "option":
		if s.k != '+' {
			return nil, 0, fmt.Errorf("the spend's type does not have the shape of %s", tyText(bg, t))
		}
		if at >= len(bits) {
			return nil, 0, errors.New("the bits run out")
		}
		bit := bits[at]
		at++
		left, right := unitTy, unitTy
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
		v, next, err := readUnderMemo(bg, arm, sArm, bits, at, memo)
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
		bg.step(t.N)
		items = make([]*Ty, t.N)
		for i := range items {
			items[i] = t.A
		}
	}
	vs, next, err := readFold(bg, items, s, bits, at, memo)
	return vs, next, err
}

func readFold(bg *budget, items []*Ty, s *sType, bits []byte, at int, memo map[*Ty]*sType) ([]any, int, error) {
	bg.step(1)
	if len(items) == 1 {
		v, next, err := readUnderMemo(bg, items[0], s, bits, at, memo)
		return []any{v}, next, err
	}
	if s.k == '1' {
		out := make([]any, len(items))
		for i, it := range items {
			v, next, err := readUnderMemo(bg, it, s, bits, at, memo)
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
	h := foldSplit(len(items))
	a, mid, err := readFold(bg, items[:h], s.a, bits, at, memo)
	if err != nil {
		return nil, 0, err
	}
	c, end, err := readFold(bg, items[h:], s.b, bits, mid, memo)
	if err != nil {
		return nil, 0, err
	}
	return append(a, c...), end, nil
}

func matches(bg *budget, v any, branch []string) (bool, error) {
	for _, c := range branch {
		bg.step(1)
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

// FollowStack follows a spend, in one reading: it reads the witness values,
// picks the path, builds the next slots, derives the next script and looks for
// it among outputs (each output's script, hex). Any refusal on the way, the
// allowance's among them, is the next state's being unknown, and says why.
func FollowStack(d Descriptor, params, slots map[string]string, stack [][]byte, outputs []string) (next Next) {
	bg := newReading()
	defer bg.finish()
	defer func() {
		if r := recover(); r != nil {
			lp, ok := r.(limitPanic)
			if !ok {
				panic(r)
			}
			next = Next{Unknown: lp.err.Error()}
		}
	}()
	return followStack(bg, d, params, slots, stack, outputs)
}

func followStack(bg *budget, d Descriptor, params, slots map[string]string, stack [][]byte, outputs []string) Next {
	leaf, reading, err := walkStack(bg, d, params, slots, stack)
	if err != nil {
		return Next{Unknown: "the walk failed: " + err.Error()}
	}
	var ps []path3
	for _, p := range d.v3.paths {
		bg.step(1)
		if p.hasLeaf && p.leaf == leaf {
			ps = append(ps, p)
		}
	}
	var path *path3
	if len(ps) == 1 {
		path = &ps[0]
	} else {
		for i := range ps {
			bg.step(1)
			v, ok := reading[ps[i].selectWitness]
			if !ok {
				return Next{Unknown: "the selecting witness " + ps[i].selectWitness + " was not reached"}
			}
			hit, err := matches(bg, v, ps[i].selectBranch)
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
	slotNames := make([]string, 0, len(path.continues))
	for slot := range path.continues {
		slotNames = append(slotNames, slot)
	}
	sort.Strings(slotNames)
	for _, slot := range slotNames {
		bg.step(1)
		how := path.continues[slot]
		if how == "same" {
			next[slot] = slots[slot]
			continue
		}
		w := strings.TrimPrefix(how, "witness:")
		v, ok := reading[w]
		if !ok {
			return Next{Unknown: "witness " + w + ", which continues names, was not reached by the spend"}
		}
		if holdsAbsent(bg, v) {
			return Next{Unknown: "witness " + w + ": " + unitPart}
		}
		s, ok := v.(string)
		if !ok {
			return Next{Unknown: "witness " + w + "'s value is not a slot value"}
		}
		next[slot] = s
	}
	x, err := deriveTree(bg, d, params, next)
	if err != nil {
		return Next{Unknown: "the next state does not derive: " + err.Error()}
	}
	var hits []int
	for i, o := range outputs {
		bg.step(1 + min(len(o), len(x.ScriptPubKey)))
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
