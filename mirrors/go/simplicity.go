package sequentiaaddress

// Simplicity programs, read with no Simplicity library.
//
// What a descriptor reader needs of a program (docs/descriptor.md, version 3):
// decoding a program from its bits, with or without witness data; its
// commitment root; the type of every node, by inference; its static cost
// bound; and the values of its witness nodes. Written from the node's C
// library (libsimplicity, in the node's src/simplicity). The jets are read
// from mirrors/fixtures/elements-jets.json, which parity/jet_table.py
// extracts from the same library. Only the standard library is used.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// JetsPath is where the jet table is read from: mirrors/fixtures/elements-jets.json.
// The default is that file seen from this directory.
var JetsPath = filepath.Join("..", "fixtures", "elements-jets.json")

// ---------------------------------------------------------------------------
// SHA-256's compression function.

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

var sha256IV = [8]uint32{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}

func rotr(x uint32, n uint) uint32 { return x>>n | x<<(32-n) }

// compress is SHA-256's compression of one 64-byte block into a 32-byte state.
func compress(state, block []byte) []byte {
	var h [8]uint32
	for i := range h {
		h[i] = binary.BigEndian.Uint32(state[4*i:])
	}
	var w [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[4*i:])
	}
	for i := 16; i < 64; i++ {
		s0 := rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ w[i-15]>>3
		s1 := rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ w[i-2]>>10
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}
	a, b, c, d, e, f, g, hh := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
	for i := 0; i < 64; i++ {
		t1 := hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + (e&f ^ ^e&g) + sha256K[i] + w[i]
		t2 := (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + (a&b ^ a&c ^ b&c)
		hh, g, f, e, d, c, b, a = g, f, e, d+t1, c, b, a, t1+t2
	}
	out := make([]byte, 32)
	for i, x := range [8]uint32{a, b, c, d, e, f, g, hh} {
		binary.BigEndian.PutUint32(out[4*i:], h[i]+x)
	}
	return out
}

// tagIV is the initial state of a Simplicity tag: the compression of the
// tag's hash written twice.
func tagIV(tag string) []byte {
	t := sha256.Sum256([]byte(tag))
	iv := make([]byte, 32)
	for i, x := range sha256IV {
		binary.BigEndian.PutUint32(iv[4*i:], x)
	}
	return compress(iv, cat(t[:], t[:]))
}

var (
	zero32     = make([]byte, 32)
	cmrIV      = map[string][]byte{}
	identityIV = tagIV("Simplicity\x1fIdentity")
	jetIV      = tagIV("Simplicity\x1fJet")
	typeIV     = map[string][]byte{}
)

func init() {
	for _, n := range []string{"iden", "unit", "injl", "injr", "take", "drop", "comp", "case", "pair",
		"disconnect", "witness", "fail"} {
		cmrIV[n] = tagIV("Simplicity\x1fCommitment\x1f" + n)
	}
	for _, n := range []string{"unit", "sum", "prod"} {
		typeIV[n] = tagIV("Simplicity\x1fType\x1f" + n)
	}
	// The unit type is interned before this runs, as a package variable.
	unitType.root = typeIV["unit"]
}

// ---------------------------------------------------------------------------
// Types: one value per type, so that equal types are the same pointer.

// sType is a Simplicity type: k is '1' (unit), '+' (sum) or '*' (product).
// Everything computed per type is held on the one value of that type, from
// its parts' when it is interned: its width, word size, root and text
// length. Nothing walks a type as a tree, which a type shared at every
// level would make exponential.
type sType struct {
	k     byte
	a, b  *sType
	id    int
	width uint64
	word  int // the word's bits, when it is a word of at most 2^25 bits
	wlog  int // log2 of the word it is, of any width, or -1
	depth int // 1 for unit, else one more than its deeper part
	// skip is the part a value of this type is read as (the library's
	// typeSkip): nil for a type of no width, the other side for a product
	// with a side of no width, else the type itself.
	skip    *sType
	root    []byte
	textLen int
}

var (
	typesMu   sync.Mutex
	typeTable = map[string]*sType{}
	unitType  = internType('1', nil, nil)
)

func internType(k byte, a, b *sType) *sType {
	typesMu.Lock()
	defer typesMu.Unlock()
	key := "1"
	if k != '1' {
		key = fmt.Sprintf("%c:%d:%d", k, a.id, b.id)
	}
	if t, ok := typeTable[key]; ok {
		return t
	}
	t := &sType{k: k, a: a, b: b, id: len(typeTable), wlog: -1, depth: 1}
	if k != '1' {
		t.depth = 1 + max(a.depth, b.depth)
	}
	switch k {
	case '+':
		w := a.width
		if b.width > w {
			w = b.width
		}
		t.width = capped(1 + w)
		if a.k == '1' && b.k == '1' {
			t.wlog = 0
		}
	case '*':
		t.width = capped(a.width + b.width)
		if a == b && a.wlog >= 0 {
			t.wlog = a.wlog + 1
		}
	}
	if t.wlog >= 0 && t.wlog <= maxWordLog {
		t.word = 1 << t.wlog
	}
	switch {
	case t.width == 0:
		t.skip = nil
	case k == '*' && a.width == 0:
		t.skip = b.skip
	case k == '*' && b.width == 0:
		t.skip = a.skip
	default:
		t.skip = t
	}
	t.root, t.textLen = typeIV["unit"], 1
	if k != '1' {
		iv := typeIV["sum"]
		if k == '*' {
			iv = typeIV["prod"]
		}
		t.root = compress(iv, cat(a.root, b.root))
		if t.word > 0 {
			t.textLen = 1 + len(fmt.Sprint(t.word))
		} else if t.wlog >= 0 {
			t.textLen = 1 << 30 // a word wider than 2^25 bits is written by its root
		} else if t.textLen = 3 + a.textLen + b.textLen; t.textLen > 1<<30 {
			t.textLen = 1 << 30
		}
	}
	typeTable[key] = t
	return t
}

func bitWidth(t *sType) uint64 { return t.width }

// maxWordLog: the widest word a reader recognises is 2^25 bits, the widest a
// written type can be. A wider word is written by its type root.
const maxWordLog = 25

// maxWitnessBits is the widest a witness node's type may be: 65,536 leaves
// of 512 bits.
const maxWitnessBits = 1 << 25

// maxTypeDepth is the deepest a type of a program's node may be.
const maxTypeDepth = 1024

func capped(x uint64) uint64 {
	if x > 0xffffffff {
		return 0xffffffff
	}
	return x
}

// wordType is the word of the given number of bits, a power of two.
func wordType(bits int) *sType {
	if bits == 1 {
		return internType('+', unitType, unitType)
	}
	h := wordType(bits / 2)
	return internType('*', h, h)
}

func wordBits(t *sType) int { return t.word }

// structureText writes a type out: 1, wN for the N-bit word, (A+B), (A*B).
func structureText(t *sType) string {
	memo := map[*sType]string{}
	var f func(t *sType) string
	f = func(t *sType) string {
		if s, ok := memo[t]; ok {
			return s
		}
		var s string
		switch {
		case t == unitType:
			s = "1"
		case wordBits(t) > 0:
			s = fmt.Sprintf("w%d", wordBits(t))
		default:
			s = "(" + f(t.a) + string(t.k) + f(t.b) + ")"
		}
		memo[t] = s
		return s
	}
	return f(t)
}

func typeRoot(t *sType) []byte { return t.root }

// structureBrief writes a type for a message: its structure text when that
// is at most 256 characters, else its root, so that no message outgrows its
// input.
func structureBrief(t *sType) string {
	if t.textLen <= 256 {
		return structureText(t)
	}
	return fmt.Sprintf("the type of root %x", typeRoot(t))
}

// ---------------------------------------------------------------------------
// The jets.

type jet struct {
	name           string
	cmr            []byte
	source, target *sType
	cost           uint64
}

type jetTrie struct {
	next map[int]*jetTrie
	jet  *jet
}

var (
	jetsOnce sync.Once
	jetsRoot *jetTrie
	jetsErr  error
)

func jets() (*jetTrie, error) {
	jetsOnce.Do(func() {
		raw, err := os.ReadFile(JetsPath)
		if err != nil {
			jetsErr = err
			return
		}
		var data struct {
			Types map[string][]string `json:"types"`
			Jets  []struct {
				Name   string `json:"name"`
				Code   []int  `json:"code"`
				Cmr    string `json:"cmr"`
				Source string `json:"source"`
				Target string `json:"target"`
				Cost   uint64 `json:"cost"`
			} `json:"jets"`
		}
		if err := json.Unmarshal(raw, &data); err != nil {
			jetsErr = err
			return
		}
		named := map[string]*sType{}
		var resolve func(string) *sType
		resolve = func(n string) *sType {
			if t, ok := named[n]; ok {
				return t
			}
			d := data.Types[n]
			var t *sType
			if d[0] == "1" {
				t = unitType
			} else {
				t = internType(d[0][0], resolve(d[1]), resolve(d[2]))
			}
			named[n] = t
			return t
		}
		root := &jetTrie{next: map[int]*jetTrie{}}
		for _, j := range data.Jets {
			node := root
			for _, c := range j.Code {
				nx, ok := node.next[c]
				if !ok {
					nx = &jetTrie{next: map[int]*jetTrie{}}
					node.next[c] = nx
				}
				node = nx
			}
			cmr, _ := hex.DecodeString(j.Cmr)
			node.jet = &jet{name: j.Name, cmr: cmr, source: resolve(j.Source), target: resolve(j.Target), cost: j.Cost}
		}
		jetsRoot = root
	})
	return jetsRoot, jetsErr
}

// ---------------------------------------------------------------------------
// Bits.

// DecodeError says why a program does not decode.
type DecodeError struct{ msg string }

func (e *DecodeError) Error() string { return e.msg }

func decodeErr(msg string) error { return &DecodeError{msg} }

type bitReader struct {
	data []byte
	pos  int
}

func (r *bitReader) bit() (int, error) {
	if r.pos >= 8*len(r.data) {
		return 0, decodeErr("the bits end early")
	}
	b := int(r.data[r.pos>>3]>>(7-uint(r.pos&7))) & 1
	r.pos++
	return b, nil
}

func (r *bitReader) bits(n int) (uint64, error) {
	var v uint64
	for i := 0; i < n; i++ {
		b, err := r.bit()
		if err != nil {
			return 0, err
		}
		v = v<<1 | uint64(b)
	}
	return v, nil
}

func (r *bitReader) bigBits(n int) (*big.Int, error) {
	v := new(big.Int)
	for i := 0; i < n; i++ {
		b, err := r.bit()
		if err != nil {
			return nil, err
		}
		v.Lsh(v, 1)
		if b == 1 {
			v.SetBit(v, 0, 1)
		}
	}
	return v, nil
}

func (r *bitReader) prefixed(inner func() (int, error)) (int, int, error) {
	b, err := r.bit()
	if err != nil || b == 0 {
		return 0, 0, err
	}
	n, err := inner()
	if err != nil {
		return 0, 0, err
	}
	v, err := r.bits(n)
	return n, int(v), err
}

func (r *bitReader) upto3() (int, error) {
	b, err := r.bit()
	if err != nil || b == 0 {
		return 1, err
	}
	b, err = r.bit()
	if err != nil {
		return 0, err
	}
	if b != 0 {
		return 0, decodeErr("a number is out of range")
	}
	b, err = r.bit()
	return 2 + b, err
}

func (r *bitReader) upto15() (int, error) {
	n, v, err := r.prefixed(r.upto3)
	return v + 1<<uint(n), err
}

func (r *bitReader) upto65535() (int, error) {
	n, v, err := r.prefixed(r.upto15)
	return v + 1<<uint(n), err
}

// natural reads a positive integer as the library's decodeUptoMaxInt reads it.
func (r *bitReader) natural() (int, error) {
	b, err := r.bit()
	if err != nil || b == 0 {
		return 1, err
	}
	n, err := r.upto65535()
	if err != nil {
		return 0, err
	}
	if n > 30 {
		return 0, decodeErr("a number is out of range")
	}
	v, err := r.bits(n)
	return 1<<uint(n) + int(v), err
}

func (r *bitReader) close() error {
	left := 8*len(r.data) - r.pos
	if left >= 8 {
		return decodeErr("the bits have bytes left over")
	}
	if left > 0 {
		v, err := r.bits(left)
		if err != nil {
			return err
		}
		if v != 0 {
			return decodeErr("the bits end in padding that is not zero")
		}
	}
	return nil
}

func (r *bitReader) bytes(n int) ([]byte, error) {
	out := make([]byte, n)
	for i := range out {
		v, err := r.bits(8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Decoding.

type sNode struct {
	tag            string
	children       []int
	jet            *jet
	wordSize       int
	wordValue      *big.Int
	hidden         []byte
	entropy        []byte
	value          []byte // a witness node's bits, given witness data
	cmr            []byte
	source, target *sType
}

func decodeJet(r *bitReader) (*jet, error) {
	root, err := jets()
	if err != nil {
		return nil, err
	}
	first, err := r.bit()
	if err != nil {
		return nil, err
	}
	node := root.next[first]
	for {
		if node == nil {
			return nil, decodeErr("an unknown jet")
		}
		if node.jet != nil {
			return node.jet, nil
		}
		c, err := r.natural()
		if err != nil {
			return nil, err
		}
		node = node.next[c]
	}
}

func decodeNode(r *bitReader, i int) (*sNode, error) {
	b, err := r.bit()
	if err != nil {
		return nil, err
	}
	if b == 1 {
		b, err = r.bit()
		if err != nil {
			return nil, err
		}
		if b == 1 {
			j, err := decodeJet(r)
			if err != nil {
				return nil, err
			}
			return &sNode{tag: "jet", jet: j}, nil
		}
		depth, err := r.natural()
		if err != nil {
			return nil, err
		}
		if depth > 32 {
			return nil, decodeErr("a word is too wide")
		}
		size := 1 << uint(depth-1)
		v, err := r.bigBits(size)
		if err != nil {
			return nil, err
		}
		return &sNode{tag: "word", wordSize: size, wordValue: v}, nil
	}
	code64, err := r.bits(2)
	if err != nil {
		return nil, err
	}
	code := int(code64)
	if code == 3 {
		b, err = r.bit()
		if err != nil {
			return nil, err
		}
		if b == 1 {
			return &sNode{tag: "witness"}, nil
		}
		h, err := r.bytes(32)
		if err != nil {
			return nil, err
		}
		return &sNode{tag: "hidden", hidden: h}, nil
	}
	sub64, err := r.bits(2)
	if err != nil {
		return nil, err
	}
	sub := int(sub64)
	if code == 2 {
		switch sub {
		case 0:
			return &sNode{tag: "iden"}, nil
		case 1:
			return &sNode{tag: "unit"}, nil
		case 2:
			e, err := r.bytes(64)
			if err != nil {
				return nil, err
			}
			return &sNode{tag: "fail", entropy: e}, nil
		}
		return nil, decodeErr("the program has a disconnect node")
	}
	var kids []int
	for j := 0; j < 2-code; j++ {
		k, err := r.natural()
		if err != nil {
			return nil, err
		}
		if k > i {
			return nil, decodeErr("a node refers past the start")
		}
		kids = append(kids, i-k)
	}
	tag := [2][4]string{{"comp", "case", "pair", "disconnect"}, {"injl", "injr", "take", "drop"}}[code][sub]
	if tag == "disconnect" {
		return nil, decodeErr("the program has a disconnect node")
	}
	return &sNode{tag: tag, children: kids}, nil
}

func checkCanonical(b *budget, nodes []*sNode) error {
	b.step(len(nodes))
	type frame struct {
		i        int
		expanded bool
	}
	var order []int
	seen := map[int]bool{}
	stack := []frame{{len(nodes) - 1, false}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[f.i] {
			continue
		}
		if f.expanded || len(nodes[f.i].children) == 0 {
			seen[f.i] = true
			order = append(order, f.i)
			continue
		}
		stack = append(stack, frame{f.i, true})
		kids := nodes[f.i].children
		for j := len(kids) - 1; j >= 0; j-- {
			if !seen[kids[j]] {
				stack = append(stack, frame{kids[j], false})
			}
		}
	}
	if len(order) != len(nodes) {
		return decodeErr("the program is not in canonical order")
	}
	for i, x := range order {
		if x != i {
			return decodeErr("the program is not in canonical order")
		}
	}
	return nil
}

// decodeProgram decodes a program. Without witness data (nil), as committed:
// witness nodes carry no value. With witness data, as a spend's pruned
// program. Returns the nodes, root last, each with its root and types, and,
// given witness data, each witness node's value bits.
// decodeProgram decodes a program. Without witness data, as committed. With
// witness data, as a spend's pruned program, its values read after
// everything else is checked.
func decodeProgram(program, witness []byte) (nodes []*sNode, err error) {
	b := &budget{}
	defer b.finish()
	defer guard(&err)
	nodes, err = decodeProgramB(b, program, witness != nil)
	if err == nil && witness != nil {
		err = readWitness(b, nodes, witness)
	}
	return nodes, err
}

// decodeProgramB decodes a program without witness data, by a spend's rules
// when spend is set.
func decodeProgramB(b *budget, program []byte, spend bool) ([]*sNode, error) {
	r := &bitReader{data: program}
	count, err := r.natural()
	if err != nil {
		return nil, err
	}
	b.step(count)
	var nodes []*sNode
	for i := 0; i < count; i++ {
		n, err := decodeNode(r, i)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if err := r.close(); err != nil {
		return nil, err
	}
	if nodes[len(nodes)-1].tag == "hidden" {
		return nil, decodeErr("the root is hidden")
	}
	for _, n := range nodes {
		some, all := false, true
		for _, c := range n.children {
			if nodes[c].tag == "hidden" {
				some = true
			} else {
				all = false
			}
		}
		if some && (n.tag != "case" || all) {
			return nil, decodeErr("a hidden node outside a case, or both of a case's children hidden")
		}
	}
	if err := checkCanonical(b, nodes); err != nil {
		return nil, err
	}
	if !spend {
		for _, n := range nodes {
			if n.tag == "hidden" && string(n.hidden) != string(failRoot()) {
				return nil, decodeErr(fmt.Sprintf("the program has a hidden node whose root %x is not a fail's; a program "+
					"compiled with debug symbols holds such nodes: seal one compiled without them", n.hidden))
			}
		}
	}
	seenHidden := map[string]bool{}
	for _, n := range nodes {
		if n.tag == "hidden" {
			h := hex.EncodeToString(n.hidden)
			if seenHidden[h] {
				return nil, decodeErr("the program's sharing is not maximal")
			}
			seenHidden[h] = true
		}
	}
	for _, n := range nodes {
		n.cmr = nodeCmr(n, nodes)
	}
	if err := inferTypes(b, nodes); err != nil {
		return nil, err
	}
	if limitOn("depth") {
		for _, n := range nodes {
			if max(n.source.depth, n.target.depth) > maxTypeDepth {
				return nil, decodeErr(fmt.Sprintf("a type of the program is more than %d levels deep, over the limit of %d", maxTypeDepth, maxTypeDepth))
			}
		}
	}
	if limitOn("width") {
		for i, n := range witnessNodeList(nodes) {
			if n.target.width > maxWitnessBits {
				return nil, decodeErr(fmt.Sprintf("witness node %d is wider than %d bits, over the limit of %d", i, maxWitnessBits, maxWitnessBits))
			}
		}
	}
	if err := checkSharing(b, nodes, false); err != nil {
		return nil, err
	}
	return nodes, nil
}

// readWitness reads each witness node's value from a spend's witness data,
// in the order the encoding lists the nodes, and checks the sharing with
// values.
func readWitness(b *budget, nodes []*sNode, witness []byte) error {
	wr := &bitReader{data: witness}
	for _, n := range nodes {
		if n.tag == "witness" {
			v, err := readValue(b, n.target, wr)
			if err != nil {
				return err
			}
			n.value = v
		}
	}
	if err := wr.close(); err != nil {
		return err
	}
	return checkSharing(b, nodes, true)
}

// readValue reads a value's bits as the library does: a part of no width is
// never visited, and a product with a side of no width is read as its other
// side (typeSkip), so every node visited reads a bit or splits into two parts
// that both hold bits.
func readValue(b *budget, t *sType, r *bitReader) ([]byte, error) {
	var out []byte
	stack := []*sType{t}
	for len(stack) > 0 {
		b.step(1)
		x := stack[len(stack)-1].skip
		stack = stack[:len(stack)-1]
		if x == nil {
			continue
		}
		if x.k == '+' {
			bit, err := r.bit()
			if err != nil {
				return nil, err
			}
			out = append(out, byte(bit))
			if bit == 1 {
				stack = append(stack, x.b)
			} else {
				stack = append(stack, x.a)
			}
		} else {
			stack = append(stack, x.b, x.a)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Commitment roots.

func wordCmr(size int, value *big.Int) []byte {
	bitExpr := func(b uint) []byte {
		iv := cmrIV["injl"]
		if b == 1 {
			iv = cmrIV["injr"]
		}
		return compress(iv, cat(zero32, cmrIV["unit"]))
	}
	var expr func(sz int, v *big.Int) []byte
	expr = func(sz int, v *big.Int) []byte {
		if sz == 1 {
			return bitExpr(v.Bit(0))
		}
		half := sz / 2
		hi := new(big.Int).Rsh(v, uint(half))
		mask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(half)), big.NewInt(1))
		lo := new(big.Int).And(v, mask)
		return compress(cmrIV["pair"], cat(expr(half, hi), expr(half, lo)))
	}
	ih := compress(identityIV, cat(zero32, expr(size, value)))
	ih = compress(ih, cat(typeRoot(unitType), typeRoot(wordType(size))))
	weight := make([]byte, 8)
	binary.BigEndian.PutUint64(weight, uint64(size))
	return compress(jetIV, cat(make([]byte, 24), weight, ih))
}

func nodeCmr(n *sNode, nodes []*sNode) []byte {
	switch n.tag {
	case "jet":
		return n.jet.cmr
	case "word":
		return wordCmr(n.wordSize, n.wordValue)
	case "hidden":
		return n.hidden
	case "fail":
		return compress(cmrIV["fail"], n.entropy)
	case "iden", "unit", "witness":
		return cmrIV[n.tag]
	}
	if len(n.children) == 1 {
		return compress(cmrIV[n.tag], cat(zero32, nodes[n.children[0]].cmr))
	}
	return compress(cmrIV[n.tag], cat(nodes[n.children[0]].cmr, nodes[n.children[1]].cmr))
}

// ---------------------------------------------------------------------------
// Type inference: unification of type variables.

type tVar struct {
	parent *tVar
	kind   byte // 0 for a free variable, else '1', '+' or '*'
	args   [2]*tVar
	frozen *sType
}

func newVar(kind byte, a, b *tVar) *tVar { return &tVar{kind: kind, args: [2]*tVar{a, b}} }

func find(x *tVar) *tVar {
	for x.parent != nil {
		if x.parent.parent != nil {
			x.parent = x.parent.parent
		}
		x = x.parent
	}
	return x
}

func unify(bg *budget, a, b *tVar) error {
	stack := [][2]*tVar{{a, b}}
	for len(stack) > 0 {
		bg.step(1)
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		x, y := find(p[0]), find(p[1])
		if x == y {
			continue
		}
		if x.kind == 0 {
			x.parent = y
			continue
		}
		if y.kind == 0 {
			y.parent = x
			continue
		}
		if x.kind != y.kind {
			return decodeErr("the program does not type")
		}
		y.parent = x
		if x.kind != '1' {
			stack = append(stack, [2]*tVar{x.args[0], y.args[0]}, [2]*tVar{x.args[1], y.args[1]})
		}
	}
	return nil
}

// varOf is a known type (a jet's, or a word's) as variables. Recursive over
// the type, whose depth the jet table and the word sizes fix (at most 13).
func varOf(b *budget, t *sType, memo map[*sType]*tVar) *tVar {
	if v, ok := memo[t]; ok {
		return v
	}
	b.step(1)
	var v *tVar
	if t.k == '1' {
		v = newVar('1', nil, nil)
	} else {
		b.enter("program")
		v = newVar(t.k, varOf(b, t.a, memo), varOf(b, t.b, memo))
		b.leave("program")
	}
	memo[t] = v
	return v
}

// freeze is the interned type of a variable, built children first without
// recursion. A variable met again while its parts are open is an infinite
// type.
func freeze(b *budget, x *tVar, visiting map[*tVar]bool) (*sType, error) {
	x = find(x)
	if x.frozen != nil {
		return x.frozen, nil
	}
	type frame struct {
		v     *tVar
		ready bool
	}
	stack := []frame{{x, false}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		y := find(f.v)
		b.step(1)
		if y.frozen != nil {
			continue
		}
		if y.kind == 0 || y.kind == '1' {
			y.frozen = unitType
			continue
		}
		if f.ready {
			delete(visiting, y)
			y.frozen = internType(y.kind, find(y.args[0]).frozen, find(y.args[1]).frozen)
			continue
		}
		if visiting[y] {
			return nil, decodeErr("the program's types are infinite")
		}
		visiting[y] = true
		stack = append(stack, frame{y, true})
		for _, a0 := range y.args {
			a := find(a0)
			if a.frozen == nil {
				if visiting[a] {
					return nil, decodeErr("the program's types are infinite")
				}
				stack = append(stack, frame{a, false})
			}
		}
	}
	return x.frozen, nil
}

func inferTypes(b *budget, nodes []*sNode) error {
	b.step(len(nodes))
	memo := map[*sType]*tVar{}
	arrows := make([][2]*tVar, 0, len(nodes))
	for _, n := range nodes {
		k := make([][2]*tVar, len(n.children))
		for i, c := range n.children {
			k[i] = arrows[c]
		}
		s, t := newVar(0, nil, nil), newVar(0, nil, nil)
		var errs []error
		u := func(x, y *tVar) { errs = append(errs, unify(b, x, y)) }
		switch n.tag {
		case "iden":
			u(s, t)
		case "unit":
			u(t, newVar('1', nil, nil))
		case "injl", "injr":
			other := newVar(0, nil, nil)
			u(k[0][0], s)
			if n.tag == "injl" {
				u(t, newVar('+', k[0][1], other))
			} else {
				u(t, newVar('+', other, k[0][1]))
			}
		case "take", "drop":
			other := newVar(0, nil, nil)
			if n.tag == "take" {
				u(s, newVar('*', k[0][0], other))
			} else {
				u(s, newVar('*', other, k[0][0]))
			}
			u(k[0][1], t)
		case "comp":
			u(k[0][0], s)
			u(k[1][1], t)
			u(k[0][1], k[1][0])
		case "pair":
			u(k[0][0], s)
			u(k[1][0], s)
			u(t, newVar('*', k[0][1], k[1][1]))
		case "case":
			a, b, c := newVar(0, nil, nil), newVar(0, nil, nil), newVar(0, nil, nil)
			u(s, newVar('*', newVar('+', a, b), c))
			for side, x := range []*tVar{a, b} {
				if nodes[n.children[side]].tag != "hidden" {
					u(k[side][0], newVar('*', x, c))
					u(k[side][1], t)
				}
			}
		case "jet":
			u(s, varOf(b, n.jet.source, memo))
			u(t, varOf(b, n.jet.target, memo))
		case "word":
			u(s, newVar('1', nil, nil))
			u(t, varOf(b, wordType(n.wordSize), memo))
		}
		for _, e := range errs {
			if e != nil {
				return e
			}
		}
		arrows = append(arrows, [2]*tVar{s, t})
	}
	root := arrows[len(arrows)-1]
	if err := unify(b, root[0], newVar('1', nil, nil)); err != nil {
		return err
	}
	if err := unify(b, root[1], newVar('1', nil, nil)); err != nil {
		return err
	}
	visiting := map[*tVar]bool{}
	for i, n := range nodes {
		var err error
		if n.source, err = freeze(b, arrows[i][0], visiting); err != nil {
			return err
		}
		if n.target, err = freeze(b, arrows[i][1], visiting); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Sharing: no two nodes may be the same expression.

func checkSharing(b *budget, nodes []*sNode, withValues bool) error {
	b.step(len(nodes))
	classes := map[string]int{}
	ids := make([]int, 0, len(nodes))
	aboveWitness := make([]bool, 0, len(nodes))
	for _, n := range nodes {
		aw := n.tag == "witness"
		for _, c := range n.children {
			aw = aw || aboveWitness[c]
		}
		aboveWitness = append(aboveWitness, aw)
		var key string
		if n.tag == "hidden" {
			key = "hidden:" + hex.EncodeToString(n.hidden)
		} else {
			payload := ""
			switch n.tag {
			case "jet":
				payload = hex.EncodeToString(n.jet.cmr)
			case "word":
				payload = fmt.Sprintf("%d:%s", n.wordSize, n.wordValue.Text(16))
			case "fail":
				payload = hex.EncodeToString(n.entropy)
			case "witness":
				if withValues {
					payload = fmt.Sprint(n.value)
				}
			}
			kids := make([]string, len(n.children))
			for i, c := range n.children {
				kids[i] = fmt.Sprint(ids[c])
			}
			key = fmt.Sprintf("%s|%s|%s|%d|%d", n.tag, strings.Join(kids, ","), payload, n.source.id, n.target.id)
		}
		if aw && !withValues {
			ids = append(ids, -1-len(ids))
			continue
		}
		if _, ok := classes[key]; ok {
			return decodeErr("the program's sharing is not maximal")
		}
		classes[key] = len(classes)
		ids = append(ids, classes[key])
	}
	return nil
}

// ---------------------------------------------------------------------------
// Cost: the library's bound analysis.

// failRoot is the one hidden node a committed program may hold: the
// commitment root of a fail node of zero entropy, the arm the compiler's
// unwrap never takes.
func failRoot() []byte { return compress(cmrIV["fail"], make([]byte, 64)) }

// cannotSucceed marks each node of a committed program that cannot succeed:
// a fail, or a hidden node (a fail's root); a case both of whose arms cannot;
// any other combinator with a child that cannot.
func cannotSucceed(nodes []*sNode) []bool {
	marks := make([]bool, len(nodes))
	for i, n := range nodes {
		switch {
		case n.tag == "fail" || n.tag == "hidden":
			marks[i] = true
		case n.tag == "case":
			marks[i] = marks[n.children[0]] && marks[n.children[1]]
		default:
			for _, c := range n.children {
				marks[i] = marks[i] || marks[c]
			}
		}
	}
	return marks
}

// costProgram is the cost program: every case with exactly one arm that
// cannot succeed has that arm replaced by a hidden node of its root. It keeps
// the committed program's sharing, is listed in canonical order, and has its
// types inferred again.
func costProgram(nodes []*sNode) (out []*sNode, err error) {
	b := &budget{}
	defer b.finish()
	defer guard(&err)
	return costProgramB(b, nodes)
}

func costProgramB(b *budget, nodes []*sNode) ([]*sNode, error) {
	b.step(len(nodes))
	marks := cannotSucceed(nodes)
	if marks[len(nodes)-1] {
		return nil, decodeErr("the program cannot succeed: its root cannot succeed, so it has no cost program")
	}
	var out []*sNode
	index := map[int]int{}
	hidden := map[string]int{}
	hiddenOf := func(root []byte) int {
		key := string(root)
		if i, ok := hidden[key]; ok {
			return i
		}
		out = append(out, &sNode{tag: "hidden", hidden: root, cmr: root})
		hidden[key] = len(out) - 1
		return len(out) - 1
	}
	type frame struct {
		i     int
		ready bool
	}
	stack := []frame{{len(nodes) - 1, false}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, ok := index[f.i]; ok {
			continue
		}
		n := nodes[f.i]
		if n.tag == "hidden" {
			index[f.i] = hiddenOf(n.hidden)
			continue
		}
		replaced := func(c int) bool { return n.tag == "case" && marks[c] }
		if !f.ready {
			stack = append(stack, frame{f.i, true})
			for j := len(n.children) - 1; j >= 0; j-- {
				c := n.children[j]
				if _, ok := index[c]; !ok && !replaced(c) {
					stack = append(stack, frame{c, false})
				}
			}
			continue
		}
		kids := make([]int, len(n.children))
		for j, c := range n.children {
			if replaced(c) {
				kids[j] = hiddenOf(nodes[c].cmr)
			} else {
				kids[j] = index[c]
			}
		}
		m := &sNode{tag: n.tag, children: kids, jet: n.jet, wordSize: n.wordSize, wordValue: n.wordValue,
			hidden: n.hidden, entropy: n.entropy, cmr: n.cmr}
		out = append(out, m)
		index[f.i] = len(out) - 1
	}
	if err := inferTypes(b, out); err != nil {
		return nil, err
	}
	return out, nil
}

const overheadMilli = 100

// costMilli is the static cost bound of a decoded program, in milli weight
// units, as the library's analyseBounds computes it. On a committed program
// holding a fail, which the library never decodes, the fail costs nothing:
// that number is not max_cost_wu, which is the bound of costProgram(nodes).
func costMilli(nodes []*sNode) uint64 {
	cost := make([]uint64, len(nodes))
	for i, n := range nodes {
		var k []uint64
		for _, c := range n.children {
			k = append(k, cost[c])
		}
		var c uint64
		switch n.tag {
		case "hidden", "fail":
			c = 0
		case "iden":
			c = overheadMilli + bitWidth(n.source)
		case "witness", "word":
			c = overheadMilli + bitWidth(n.target)
		case "jet":
			c = overheadMilli + n.jet.cost
		case "unit":
			c = overheadMilli
		case "case":
			m := k[0]
			if k[1] > m {
				m = k[1]
			}
			c = overheadMilli + m
		case "comp":
			c = overheadMilli + bitWidth(nodes[n.children[0]].target) + k[0] + k[1]
		case "pair":
			c = overheadMilli + k[0] + k[1]
		default:
			c = overheadMilli + k[0]
		}
		cost[i] = capped(c)
	}
	return cost[len(cost)-1]
}

func witnessNodeList(nodes []*sNode) []*sNode {
	var out []*sNode
	for _, n := range nodes {
		if n.tag == "witness" {
			out = append(out, n)
		}
	}
	return out
}

func programRoot(nodes []*sNode) string { return hex.EncodeToString(nodes[len(nodes)-1].cmr) }

// ---------------------------------------------------------------------------
// Walking a template's program and a spend's pruned program together.

// walkPrograms pairs each template node with the pruned node at the same
// position, from the root, and returns, for each template witness index, the
// pruned witness nodes at its positions.
func walkPrograms(b *budget, template, pruned []*sNode) (map[int][]*sNode, error) {
	tIndex := map[int]int{}
	for i, n := range template {
		if n.tag == "witness" {
			tIndex[i] = len(tIndex)
		}
	}
	reached := map[int][]*sNode{}
	done := map[[2]int]bool{}
	differ := errors.New("the pruned program differs from the template's at a position")
	stack := [][2]int{{len(template) - 1, len(pruned) - 1}}
	for len(stack) > 0 {
		b.step(1)
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if done[p] {
			continue
		}
		done[p] = true
		t, q := template[p[0]], pruned[p[1]]
		if t.tag != q.tag {
			return nil, differ
		}
		switch t.tag {
		case "jet":
			if string(t.jet.cmr) != string(q.jet.cmr) {
				return nil, differ
			}
		case "word":
			if t.wordSize != q.wordSize || t.wordValue.Cmp(q.wordValue) != 0 {
				return nil, differ
			}
		case "fail":
			if string(t.entropy) != string(q.entropy) {
				return nil, differ
			}
		case "witness":
			k := tIndex[p[0]]
			reached[k] = append(reached[k], q)
			continue
		}
		for j, tc := range t.children {
			pc := q.children[j]
			if pruned[pc].tag == "hidden" {
				if string(template[tc].cmr) != string(pruned[pc].hidden) {
					return nil, differ
				}
				continue
			}
			if template[tc].tag == "hidden" {
				return nil, differ
			}
			stack = append(stack, [2]int{tc, pc})
		}
	}
	return reached, nil
}

// sortedInts returns the keys of a map in order.
func sortedInts(m map[int][]*sNode) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
