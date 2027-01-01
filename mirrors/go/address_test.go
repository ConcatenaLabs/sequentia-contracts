package sequentiaaddress

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func descriptorDirs(t *testing.T) []string {
	var dirs []string
	for _, base := range []string{filepath.Join("..", "..", "templates"), filepath.Join("..", "fixtures")} {
		paths, err := filepath.Glob(filepath.Join(base, "*", "descriptor.json"))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			dirs = append(dirs, filepath.Dir(p))
		}
	}
	sort.Strings(dirs)
	if len(dirs) == 0 {
		t.Fatal("no templates")
	}
	return dirs
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type vectorHead struct {
	Vectors      int    `json:"vectors"`
	TemplateHash string `json:"template_hash"`
	CMR          string `json:"cmr"`
}

type vectorsV1 struct {
	Addresses []struct {
		Name   string            `json:"name"`
		Params map[string]string `json:"params"`
		Derived
	} `json:"addresses"`
}

type vectorsV2 struct {
	Addresses []struct {
		Name   string            `json:"name"`
		Params map[string]string `json:"params"`
		Slots  map[string]string `json:"slots"`
		TreeDerived
	} `json:"addresses"`
}

// TestStakerFeeTemplates pins the templates that pay the staker fee and the
// script they pay it to.
func TestStakerFeeTemplates(t *testing.T) {
	load := func(name string) Descriptor {
		d, err := ParseDescriptor(readFile(t, filepath.Join("..", "..", "templates", name, "descriptor.json")))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return d
	}
	drip, err := DeriveTree(load("seqdex_fee_drip"), map[string]string{"DRIP_DENOM": "00000000000005a0"}, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if drip.ScriptPubKey != "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c" {
		t.Fatalf("the fee covenant's script is %s", drip.ScriptPubKey)
	}
	spk, err := hex.DecodeString(drip.ScriptPubKey)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(spk)
	for name, want := range map[string]string{
		"seqdex_order_4":       "2dcfaa14368dd11d685fa6bcfd21a3d19828a8714c606b6027942a776c53fc67",
		"seqdex_pool_3":        "cc8fb0cdf5cee41e10886c99d20bd2c3c021bd65b148ac885cf8a2c4de97c779",
		"seqdex_round_order_2": "93541f33d595e17cbe575af174e63c3375c22a7cda05d963cd721266443f0848",
	} {
		if got := load(name).TemplateHash; got != want {
			t.Fatalf("%s: template hash %s, want %s", name, got, want)
		}
		var v vectorsV2
		raw := readFile(t, filepath.Join("..", "..", "templates", name, "vectors.json"))
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		params := v.Addresses[0].Params
		if params["FEE_SCRIPT"] != hex.EncodeToString(digest[:]) || params["FEE_BPS"] != "0000000000000005" {
			t.Fatalf("%s: wrong default fee terms", name)
		}
	}
}

// TestPerpLiqAuxTemplates pins the perpetuals liquidation clock and auxiliary
// escrow, and the order of the values in their data leaves.
func TestPerpLiqAuxTemplates(t *testing.T) {
	for _, c := range []struct{ name, hash, fields string }{
		{"seqdex_perp_liq_init_clock", "3bca869b2b2f19c71945f7e6dbc5c4116e767eca2a67f11c0c035118b828e599",
			"VAULT_TOKEN_ASSET VAULT_ID FUNDING_EPOCH ANCHOR_CMR PRINCIPAL_CMR_SET_HASH CONTEST_CLOCK_CMR " +
				"X_T WT_T_1 WT_T_2 WT_T_3 MIN_T0 MATURED"},
		{"seqdex_perp_aux_escrow", "75dd4bb9660d0a4762a588b6531428390076570fea1a537542ce1546d85806b9",
			"VAULT_TOKEN_ASSET VAULT_ID FUNDING_EPOCH ANCHOR_CMR PRINCIPAL_CMR_SET_HASH AUX_ASSET X_T X_L"},
	} {
		dir := filepath.Join("..", "..", "templates", c.name)
		d, err := ParseDescriptor(readFile(t, filepath.Join(dir, "descriptor.json")))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if d.TemplateHash != c.hash {
			t.Fatalf("%s: template hash %s, want %s", c.name, d.TemplateHash, c.hash)
		}
		var v vectorsV2
		if err := json.Unmarshal(readFile(t, filepath.Join(dir, "vectors.json")), &v); err != nil {
			t.Fatal(err)
		}
		for _, a := range v.Addresses {
			data := ""
			for _, f := range strings.Fields(c.fields) {
				data += a.Params[f] + a.Slots[f]
			}
			got, err := DeriveTree(d, a.Params, a.Slots)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if got.Leaves["terms"].Data != data {
				t.Fatalf("%s: %s: data leaf %s, want %s", c.name, a.Name, got.Leaves["terms"].Data, data)
			}
		}
	}
}

// TestVectors checks the Go mirror against every template's and fixture's golden vectors.
func TestVectors(t *testing.T) {
	sawTree := false
	for _, dir := range descriptorDirs(t) {
		d, err := ParseDescriptor(readFile(t, filepath.Join(dir, "descriptor.json")))
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		h, err := TemplateHash(d.Template)
		if err != nil || h != d.TemplateHash {
			t.Fatalf("%s: template hash %s, want %s (%v)", dir, h, d.TemplateHash, err)
		}
		vraw := readFile(t, filepath.Join(dir, "vectors.json"))
		var head vectorHead
		if err := json.Unmarshal(vraw, &head); err != nil {
			t.Fatal(err)
		}
		if head.TemplateHash != d.TemplateHash || head.Vectors != d.Version {
			t.Fatalf("%s: vectors %d for template %s", dir, head.Vectors, head.TemplateHash)
		}
		n := 0
		if d.Version == 1 {
			var v vectorsV1
			if err := json.Unmarshal(vraw, &v); err != nil {
				t.Fatal(err)
			}
			for _, c := range v.Addresses {
				got, err := Derive(d, c.Params)
				if err != nil {
					t.Fatalf("%s: %s: %v", dir, c.Name, err)
				}
				if !reflect.DeepEqual(*got, c.Derived) {
					t.Errorf("%s: %s:\n got %+v\nwant %+v", dir, c.Name, *got, c.Derived)
				}
				n++
			}
		} else {
			sawTree = true
			var v vectorsV2
			if err := json.Unmarshal(vraw, &v); err != nil {
				t.Fatal(err)
			}
			for _, c := range v.Addresses {
				got, err := DeriveTree(d, c.Params, c.Slots)
				if err != nil {
					t.Fatalf("%s: %s: %v", dir, c.Name, err)
				}
				if !reflect.DeepEqual(*got, c.TreeDerived) {
					t.Errorf("%s: %s:\n got %+v\nwant %+v", dir, c.Name, *got, c.TreeDerived)
				}
				n++
			}
		}
		t.Logf("%s: %d address vectors agree", dir, n)
	}
	if !sawTree {
		t.Fatal("no version 2 template")
	}
}

func TestBech32mMatchesBIP350(t *testing.T) {
	program, _ := hex.DecodeString("751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6")
	want := "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y"
	if got := SegwitV1Address("bc", program); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

// A version 1 template is its version 2 tree: the fixture is one_key written
// as version 2, and has its addresses.
func TestVersionOneIsATree(t *testing.T) {
	var a vectorsV1
	var b vectorsV2
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "..", "templates", "one_key", "vectors.json")), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "fixtures", "one_key_as_v2", "vectors.json")), &b); err != nil {
		t.Fatal(err)
	}
	if len(a.Addresses) != len(b.Addresses) {
		t.Fatal("not the same instances")
	}
	for i, x := range a.Addresses {
		y := b.Addresses[i]
		if !reflect.DeepEqual(x.Address, y.Address) || x.DataLeaf != y.Leaves["params"].Hash ||
			x.ProgramLeaf != y.Leaves["program"].Hash || x.ParamBytes != y.Leaves["params"].Data {
			t.Fatalf("%s: the version 2 form differs", x.Name)
		}
	}
}

type refusal struct {
	Name   string            `json:"name"`
	Base   string            `json:"base"`
	Edit   []json.RawMessage `json:"edit"`
	Text   [][2]string       `json:"text"`
	Reseal *bool             `json:"reseal"`
	Derive *struct {
		Params map[string]string `json:"params"`
		Slots  map[string]string `json:"slots"`
	} `json:"derive"`
	Expect string `json:"expect"`
	Accept bool   `json:"accept"`
}

func applyEdit(t *testing.T, doc any, raw json.RawMessage) {
	t.Helper()
	opAny, err := decodeNumbers(raw)
	if err != nil {
		t.Fatal(err)
	}
	op := opAny.(map[string]any)
	at := op["at"].([]any)
	target := doc
	step := func(c any, k any) any {
		switch x := k.(type) {
		case string:
			return c.(map[string]any)[x]
		case json.Number:
			i, _ := x.Int64()
			return c.([]any)[i]
		}
		t.Fatalf("bad path %v", k)
		return nil
	}
	for _, k := range at[:len(at)-1] {
		target = step(target, k)
	}
	last := at[len(at)-1]
	setIn := func(v any) {
		switch x := last.(type) {
		case string:
			target.(map[string]any)[x] = v
		case json.Number:
			i, _ := x.Int64()
			target.([]any)[i] = v
		}
	}
	switch {
	case op["set"] != nil || hasKey(op, "set"):
		setIn(op["set"])
	case hasKey(op, "delete"):
		switch x := last.(type) {
		case string:
			delete(target.(map[string]any), x)
		case json.Number:
			i, _ := x.Int64()
			// Deleting from an array changes its length: rebuild it in its parent.
			arr := target.([]any)
			parent := doc
			for _, k := range at[:len(at)-2] {
				parent = step(parent, k)
			}
			out := append(append([]any{}, arr[:i]...), arr[i+1:]...)
			switch pk := at[len(at)-2].(type) {
			case string:
				parent.(map[string]any)[pk] = out
			case json.Number:
				j, _ := pk.Int64()
				parent.([]any)[j] = out
			}
		}
	case hasKey(op, "append"):
		cur := step(target, last).([]any)
		setIn(append(cur, op["append"]))
	case hasKey(op, "suffix"):
		setIn(step(target, last).(string) + op["suffix"].(string))
	case hasKey(op, "repeat"):
		times, _ := op["times"].(json.Number).Int64()
		setIn(strings.Repeat(op["repeat"].(string), int(times)))
	default:
		t.Fatalf("unknown edit %s", raw)
	}
}

func hasKey(m map[string]any, k string) bool {
	_, ok := m[k]
	return ok
}

// basePath is a case's base: a template directory's descriptor.json, or the
// file named.
func basePath(c refusal) string {
	if strings.HasSuffix(c.Base, ".json") {
		return filepath.Join("..", "..", c.Base)
	}
	return filepath.Join("..", "..", c.Base, "descriptor.json")
}

// rustReader is what this reader says of every version 3 file.
const rustReader = "read by the Rust reader alone"

func refusalText(t *testing.T, c refusal) []byte {
	raw := readFile(t, basePath(c))
	if len(c.Text) > 0 {
		text := string(raw)
		for _, r := range c.Text {
			if !strings.Contains(text, r[0]) {
				t.Fatalf("%s: %q is not in the file", c.Name, r[0])
			}
			text = strings.Replace(text, r[0], r[1], 1)
		}
		return []byte(text)
	}
	doc, err := decodeNumbers(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range c.Edit {
		applyEdit(t, doc, op)
	}
	d := doc.(map[string]any)
	if c.Reseal == nil || *c.Reseal {
		traw, err := json.Marshal(d["template"])
		if err != nil {
			t.Fatal(err)
		}
		h, err := TemplateHash(traw)
		if err != nil {
			t.Fatal(err)
		}
		d["template_hash"] = h
	}
	out, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRefusals reads every case of mirrors/fixtures/refusals.json and requires
// each to be refused for its reason.
func TestRefusals(t *testing.T) {
	var doc struct {
		Cases []refusal `json:"cases"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "fixtures", "refusals.json")), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 50 {
		t.Fatalf("%d cases", len(doc.Cases))
	}
	refusals := 0
	for _, c := range doc.Cases {
		raw := refusalText(t, c)
		d, err := ParseDescriptor(raw)
		if strings.HasSuffix(c.Base, ".json") {
			// Version 3 is the Rust reader's: this reader refuses every such
			// file, at the lexical layer if its text breaks the rule there,
			// else by naming the Rust reader.
			if err == nil || !strings.Contains(err.Error(), rustReader) && !strings.Contains(err.Error(), c.Expect) {
				t.Errorf("%s: %v", c.Name, err)
			}
			continue
		}
		if c.Accept {
			if err != nil {
				t.Errorf("%s: refused: %v", c.Name, err)
			}
			continue
		}
		refusals++
		if c.Derive != nil {
			if err != nil {
				t.Fatalf("%s: the descriptor is refused: %v", c.Name, err)
			}
			_, err = DeriveTree(d, c.Derive.Params, c.Derive.Slots)
		}
		if err == nil {
			t.Errorf("%s: ACCEPTED", c.Name)
		} else if !strings.Contains(err.Error(), c.Expect) {
			t.Errorf("%s: refused, but not for %q: %v", c.Name, c.Expect, err)
		}
	}
	t.Logf("%d refusals made, each for its reason; %d files read", refusals, len(doc.Cases)-refusals)
}

type lexicalCase struct {
	Name   string `json:"name"`
	Hex    string `json:"hex"`
	Recipe *struct {
		Prefix string `json:"prefix"`
		Fill   string `json:"fill"`
		Suffix string `json:"suffix"`
		Total  int    `json:"total"`
	} `json:"recipe"`
	Refused     *string         `json:"refused"`
	Value       json.RawMessage `json:"value"`
	ValueSHA256 string          `json:"value_sha256"`
}

// sortedJSON writes a value as compact JSON with sorted keys.
func sortedJSON(v any) string {
	b, _ := json.Marshal(v) // encoding/json sorts map keys
	return string(b)
}

// TestLexical reads mirrors/fixtures/lexical.json: the lexical rule, on the
// file's bytes.
func TestLexical(t *testing.T) {
	var doc struct {
		Cases []lexicalCase `json:"cases"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "fixtures", "lexical.json")), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 70 {
		t.Fatalf("%d cases", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		var data []byte
		if c.Recipe != nil {
			r := c.Recipe
			data = []byte(r.Prefix + strings.Repeat(r.Fill, r.Total-len(r.Prefix)-len(r.Suffix)) + r.Suffix)
		} else {
			var err error
			if data, err = hex.DecodeString(c.Hex); err != nil {
				t.Fatal(err)
			}
		}
		v, err := ParseJSON(data)
		switch {
		case c.Refused != nil:
			if err == nil || !strings.Contains(err.Error(), *c.Refused) || len(err.Error()) >= 200 {
				t.Errorf("%s: %v, not %q", c.Name, err, *c.Refused)
			}
		case err != nil:
			t.Errorf("%s: refused: %v", c.Name, err)
		case c.ValueSHA256 != "":
			sum := sha256.Sum256([]byte(sortedJSON(v)))
			if hex.EncodeToString(sum[:]) != c.ValueSHA256 {
				t.Errorf("%s: another value", c.Name)
			}
		default:
			want, err := decodeNumbers(c.Value)
			if err != nil || !reflect.DeepEqual(v, want) {
				t.Errorf("%s: %v, not %s", c.Name, v, c.Value)
			}
		}
	}
}

func TestAVersion3FileNamesTheRustReader(t *testing.T) {
	_, err := ParseDescriptor(readFile(t, filepath.Join("..", "..", "templates", "one_key", "descriptor.v3.json")))
	if err == nil || !strings.Contains(err.Error(), rustReader) {
		t.Errorf("%v", err)
	}
}

func unsortedRoot(n *node, leaves map[string]LeafVector) []byte {
	if n.kind == "branch" {
		return Tagged("TapBranch/elements", cat(unsortedRoot(n.a, leaves), unsortedRoot(n.b, leaves)))
	}
	b, _ := hex.DecodeString(leaves[n.name].Hash)
	return b
}

// The vectors refuse a mirror that does not sort a branch, or that drops the
// output key's parity from a control block.
func TestVectorsCatchMistakes(t *testing.T) {
	for _, dir := range descriptorDirs(t) {
		d, err := ParseDescriptor(readFile(t, filepath.Join(dir, "descriptor.json")))
		if err != nil {
			t.Fatal(err)
		}
		if d.Version != 2 {
			continue
		}
		var v vectorsV2
		if err := json.Unmarshal(readFile(t, filepath.Join(dir, "vectors.json")), &v); err != nil {
			t.Fatal(err)
		}
		wrong, odd := 0, 0
		for _, c := range v.Addresses {
			if hex.EncodeToString(unsortedRoot(d.model.tree, c.Leaves)) != c.MerkleRoot {
				wrong++
			}
			if c.OutputKeyParity == 1 {
				odd++
				for _, l := range c.Leaves {
					if b, _ := hex.DecodeString(l.ControlBlock); len(b) > 0 && b[0]&1 == 0 {
						t.Fatalf("%s: %s: a control block without the parity", dir, c.Name)
					}
				}
			}
		}
		hasBranch := d.model.tree.kind == "branch"
		hasInputs := len(d.model.params) > 0 || len(d.model.slots) > 0
		if (hasBranch && wrong < 2) || (hasInputs && odd == 0) {
			t.Fatalf("%s: %d vectors catch an unsorted branch, %d have an odd key", dir, wrong, odd)
		}
	}
}

func TestScriptNumIsMinimal(t *testing.T) {
	for v, want := range map[uint64]string{0: "00", 16: "60", 17: "0111", 0x80: "028000", 0x400002: "03020040"} {
		if got := hex.EncodeToString(ScriptNum(v)); got != want {
			t.Fatalf("%d: %s, want %s", v, got, want)
		}
	}
}

const xOfG = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

func oneKey(t *testing.T) []byte {
	return readFile(t, filepath.Join("..", "..", "templates", "one_key", "descriptor.json"))
}

// resealed edits the one-key template and recomputes its hash.
func resealed(t *testing.T, edit func(map[string]any)) []byte {
	v, err := decodeNumbers(oneKey(t))
	if err != nil {
		t.Fatal(err)
	}
	d := v.(map[string]any)
	tmpl := d["template"].(map[string]any)
	edit(tmpl)
	traw, err := json.Marshal(tmpl)
	if err != nil {
		t.Fatal(err)
	}
	h, err := TemplateHash(traw)
	if err != nil {
		t.Fatal(err)
	}
	d["template_hash"] = h
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func refused(t *testing.T, raw []byte, words string) {
	t.Helper()
	_, err := ParseDescriptor(raw)
	if err == nil || !strings.Contains(err.Error(), words) {
		t.Fatalf("want an error containing %q, got %v", words, err)
	}
}

func TestKeyPathMustBeDeclared(t *testing.T) {
	refused(t, resealed(t, func(m map[string]any) { m["internal_key"] = xOfG }), "no key path")
	ok := resealed(t, func(m map[string]any) {
		m["internal_key"] = xOfG
		m["key_path"] = "cooperative"
		m["paths"] = append(m["paths"].([]any), map[string]any{"name": "cooperative",
			"who": "the holder of the internal key", "effect": "Spends the output into any transaction that key signs."})
	})
	d, err := ParseDescriptor(ok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Derive(d, map[string]string{"PK": xOfG}); err != nil {
		t.Fatal(err)
	}
	refused(t, resealed(t, func(m map[string]any) { m["internal_key"] = xOfG; m["key_path"] = "cooperative" }), "paths")
	refused(t, resealed(t, func(m map[string]any) { m["key_path"] = "spend" }), "NUMS")
}

func TestUnknownFieldsAreRefused(t *testing.T) {
	refused(t, resealed(t, func(m map[string]any) { m["expiry"] = json.Number("5") }), "unknown field expiry")
	// Go's decoder matches field names without regard to case; this reader does not.
	refused(t, resealed(t, func(m map[string]any) { m["Layout"] = "fixed-root" }), "unknown field Layout")
}

func TestHexWithTrailingJunkIsRefused(t *testing.T) {
	d, err := ParseDescriptor(oneKey(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{xOfG + "zz", xOfG + "0", strings.ToUpper(xOfG), xOfG[:62]} {
		if _, err := Derive(d, map[string]string{"PK": bad}); err == nil {
			t.Fatalf("%s was accepted", bad)
		}
	}
}

func TestProtoChainAndLeaf(t *testing.T) {
	var vec vectorsV2
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "..", "templates", "one_key_exit", "vectors.json")), &vec); err != nil {
		t.Fatal(err)
	}
	v0 := vec.Addresses[0]
	loadExit := func() map[string]any {
		raw := readFile(t, filepath.Join("..", "..", "templates", "one_key_exit", "descriptor.json"))
		v, err := decodeNumbers(raw)
		if err != nil {
			t.Fatal(err)
		}
		return v.(map[string]any)
	}
	sealAndDerive := func(d map[string]any) *TreeDerived {
		traw, err := json.Marshal(d["template"])
		if err != nil {
			t.Fatal(err)
		}
		h, err := TemplateHash(traw)
		if err != nil {
			t.Fatal(err)
		}
		d["template_hash"] = h
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseDescriptor(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DeriveTree(parsed, v0.Params, v0.Slots)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// Chain + Simplicity leaf named __proto__.
	d := loadExit()
	d["chains"].([]any)[0].(map[string]any)["name"] = "__proto__"
	tmpl := d["template"].(map[string]any)
	branch := tmpl["tree"].(map[string]any)["branch"].([]any)
	sub := branch[0].(map[string]any)["branch"].([]any)
	sub[0].(map[string]any)["leaf"] = "__proto__"
	tmpl["paths"].([]any)[0].(map[string]any)["leaf"] = "__proto__"
	got := sealAndDerive(d)
	if got.Address["__proto__"] != v0.Address["sequentia-testnet"] {
		t.Fatalf("address[__proto__] = %q, want %q", got.Address["__proto__"], v0.Address["sequentia-testnet"])
	}
	if got.Leaves["__proto__"] != v0.Leaves["spend"] {
		t.Fatalf("leaves[__proto__] = %+v, want %+v", got.Leaves["__proto__"], v0.Leaves["spend"])
	}

	// Tapscript leaf named __proto__.
	d = loadExit()
	tmpl = d["template"].(map[string]any)
	tmpl["tree"].(map[string]any)["branch"].([]any)[1].(map[string]any)["leaf"] = "__proto__"
	tmpl["paths"].([]any)[1].(map[string]any)["leaf"] = "__proto__"
	got = sealAndDerive(d)
	if got.Leaves["__proto__"] != v0.Leaves["exit"] {
		t.Fatalf("tapscript leaves[__proto__] = %+v, want %+v", got.Leaves["__proto__"], v0.Leaves["exit"])
	}

	// Data leaf named __proto__.
	d = loadExit()
	tmpl = d["template"].(map[string]any)
	tmpl["tree"].(map[string]any)["branch"].([]any)[0].(map[string]any)["branch"].([]any)[1].(map[string]any)["leaf"] = "__proto__"
	got = sealAndDerive(d)
	if got.Leaves["__proto__"] != v0.Leaves["params"] {
		t.Fatalf("data leaves[__proto__] = %+v, want %+v", got.Leaves["__proto__"], v0.Leaves["params"])
	}
}

func TestLeafVectorRefusesNull(t *testing.T) {
	zeroHash := strings.Repeat("00", 32)
	for _, field := range []string{"control_block", "script", "data"} {
		raw := []byte(`{"hash":"` + zeroHash + `","` + field + `":null}`)
		var lv LeafVector
		err := json.Unmarshal(raw, &lv)
		if err == nil || !strings.Contains(err.Error(), "is not a string") {
			t.Errorf("field %s=null: got err=%v, want 'is not a string'", field, err)
		}
	}
	// Explicit null inside a vectorsV2 file is also refused.
	vraw := readFile(t, filepath.Join("..", "..", "templates", "one_key_exit", "vectors.json"))
	mutated := strings.Replace(string(vraw), `"data": "`, `"control_block": null, "data": "`, 1)
	var v2 vectorsV2
	err := json.Unmarshal([]byte(mutated), &v2)
	if err == nil || !strings.Contains(err.Error(), "is not a string") {
		t.Errorf("vectorsV2 with control_block=null: got err=%v, want 'is not a string'", err)
	}
}

func TestBriefPreservesUTF8AndDecodeNumbersRejectsTrailingDelimiter(t *testing.T) {
	key := strings.Repeat("a", 63) + "😀" + "b"
	raw := []byte(`{"` + key + `":1,"` + key + `":2}`)
	_, err := ParseJSON(raw)
	if err == nil || !strings.Contains(err.Error(), "appears twice") {
		t.Fatalf("expected duplicate field error, got %v", err)
	}
	if !strings.Contains(err.Error(), strings.Repeat("a", 63)+"😀...") {
		t.Fatalf("brief split a multi-byte rune: %q", err.Error())
	}
	if _, err := CanonicalJSON([]byte(`{}}`)); err == nil {
		t.Fatalf("expected CanonicalJSON to reject trailing delimiter")
	}
	if _, err := CanonicalJSON([]byte(`{}`)); err != nil {
		t.Fatalf("expected CanonicalJSON to accept empty object: %v", err)
	}
}
