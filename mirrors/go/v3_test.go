package sequentiaaddress

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T, path string) map[string]any {
	t.Helper()
	v, err := decodeNumbers(newReading(), readFile(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func vectors3(t *testing.T, name string) map[string]any {
	return load(t, filepath.Join("..", "..", "docs", "descriptor-vectors", name))
}

func strMap(v any) map[string]string {
	out := map[string]string{}
	for k, x := range v.(map[string]any) {
		out[k] = x.(string)
	}
	return out
}

func stackOf(t *testing.T, v any) [][]byte {
	var out [][]byte
	for _, x := range v.([]any) {
		b, err := hex.DecodeString(x.(string))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

func parseValue(t *testing.T, v any) Descriptor {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	d, err := ParseDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func num(v any) int64 {
	n, _ := v.(json.Number).Int64()
	return n
}

// TestForms reads every form case of mirrors/fixtures/refusals.json.
func TestForms(t *testing.T) {
	var doc struct {
		Forms []struct {
			refusal
			Leaf   string            `json:"leaf"`
			Values map[string]string `json:"values"`
			Expect *string           `json:"expect"`
		} `json:"forms"`
	}
	if err := json.Unmarshal(readFile(t, filepath.Join("..", "fixtures", "refusals.json")), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Forms) < 20 {
		t.Fatalf("%d forms", len(doc.Forms))
	}
	for _, c := range doc.Forms {
		d, err := ParseDescriptor(refusalText(t, c.refusal))
		if err != nil {
			t.Errorf("%s: refused: %v", c.Name, err)
			continue
		}
		want := ""
		if c.Expect != nil {
			want = *c.Expect
		}
		if got := ReadableForm(d, c.Leaf, c.Values); got != want {
			t.Errorf("%s: read as %q, not %q", c.Name, got, want)
		}
	}
}

func TestReSealsKeepTheirVersion2Outputs(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "templates", "*", "descriptor.v3.json"))
	if err != nil || len(paths) != 9 {
		t.Fatalf("%d re-seals: %v", len(paths), err)
	}
	for _, p := range paths {
		d, err := ParseDescriptor(readFile(t, p))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		var v3, v2 struct {
			TemplateHash string `json:"template_hash"`
			Addresses    []struct {
				Params       map[string]string     `json:"params"`
				Slots        map[string]string     `json:"slots"`
				Leaves       map[string]LeafVector `json:"leaves"`
				ScriptPubKey string                `json:"script_pubkey"`
				OutputKey    string                `json:"output_key"`
			} `json:"addresses"`
		}
		if err := json.Unmarshal(readFile(t, strings.Replace(p, "descriptor.v3.json", "vectors.v3.json", 1)), &v3); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(readFile(t, strings.Replace(p, "descriptor.v3.json", "vectors.json", 1)), &v2); err != nil {
			t.Fatal(err)
		}
		if v3.TemplateHash != d.TemplateHash {
			t.Errorf("%s: template hash", p)
		}
		for i, c := range v3.Addresses {
			slots := c.Slots
			if slots == nil {
				slots = map[string]string{}
			}
			x, err := DeriveTree(d, c.Params, slots)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			if !reflect.DeepEqual(x.Leaves, c.Leaves) || x.ScriptPubKey != c.ScriptPubKey ||
				x.ScriptPubKey != v2.Addresses[i].ScriptPubKey || x.OutputKey != v2.Addresses[i].OutputKey {
				t.Errorf("%s: instance %d differs", p, i)
			}
		}
	}
}

func TestTypesAndValues(t *testing.T) {
	v := vectors3(t, "types.json")
	for _, ci := range v["types"].([]any) {
		c := ci.(map[string]any)
		type parsed struct {
			ty  *Ty
			err error
		}
		r := within(t, 5*time.Second, c["type"].(string), func() parsed {
			ty, err := ParseType(c["type"].(string))
			return parsed{ty, err}
		})
		ty, err := r.ty, r.err
		if err != nil {
			t.Fatal(err)
		}
		if n := leafCount(newReading(), ty); int64(n) != num(c["leaves"]) {
			t.Errorf("%s: %d leaves", c["type"], n)
		}
		if ty.String() != c["type"] || StructureText(ty) != c["structure"] || int64(BitWidth(ty)) != num(c["bit_width"]) {
			t.Errorf("%s: %s %s %d", c["type"], ty, StructureText(ty), BitWidth(ty))
		}
		for _, xi := range c["values"].([]any) {
			x := xi.(map[string]any)
			bits, err := ValueBits(ty, x["json"])
			if err != nil {
				t.Fatalf("%s: %v", c["type"], err)
			}
			text := make([]byte, len(bits))
			for i, b := range bits {
				text[i] = '0' + b
			}
			if string(text) != x["bits"] {
				t.Errorf("%s: bits %s", c["type"], text)
			}
			back, at, err := BitsValue(ty, bits, 0)
			if err != nil || at != len(bits) || !reflect.DeepEqual(back, x["json"]) {
				t.Errorf("%s: %v does not read back: %v %v", c["type"], x["json"], back, err)
			}
		}
	}
	for _, s := range v["refused_types"].([]any) {
		if _, err := ParseType(s.(string)); err == nil {
			t.Errorf("type %q was read", s)
		}
	}
	for _, s := range v["over_limit"].([]any) {
		err := within(t, 5*time.Second, s.(string), func() error {
			_, err := ParseType(s.(string))
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "over the limit of 512") {
			t.Errorf("type %q: %v", s, err)
		}
	}
	for _, ci := range v["refused_values"].([]any) {
		c := ci.(map[string]any)
		ty, _ := ParseType(c["type"].(string))
		if _, err := ValueBits(ty, c["json"]); err == nil {
			t.Errorf("%v was read", c)
		}
	}
}

func TestPrograms(t *testing.T) {
	ps := vectors3(t, "programs.json")["programs"].([]any)
	for _, pi := range ps {
		p := pi.(map[string]any)
		b, err := base64.StdEncoding.DecodeString(p["program"].(string))
		if err != nil {
			t.Fatal(err)
		}
		type answer struct {
			nodes      []*sNode
			got        []string
			cost, zero uint64
			err        error
		}
		a := within(t, 5*time.Second, p["name"].(string), func() answer {
			nodes, err := decodeProgram(b, nil)
			if err != nil {
				return answer{err: err}
			}
			cp, err := costProgram(nodes)
			if err != nil {
				return answer{err: err}
			}
			var got []string
			for _, n := range witnessNodeList(nodes) {
				got = append(got, structureBrief(newReading(), n.target))
			}
			return answer{nodes, got, costMilli(newReading(), cp), costMilli(newReading(), nodes), nil}
		})
		if why, ok := p["refused"].(string); ok {
			if a.err == nil || !strings.Contains(a.err.Error(), why) {
				t.Errorf("%s: %v", p["name"], a.err)
			}
			continue
		}
		if a.err != nil {
			t.Fatalf("%s: %v", p["name"], a.err)
		}
		nodes, got := a.nodes, a.got
		var want []string
		for _, w := range p["witness_nodes"].([]any) {
			want = append(want, w.(map[string]any)["structure"].(string))
		}
		c := a.cost
		if programRoot(nodes) != p["cmr"] || !reflect.DeepEqual(got, want) || int64(c) != num(p["cost_milli"]) ||
			int64((c+999)/1000) != num(p["max_cost_wu"]) {
			t.Errorf("%s: root %s, nodes %v, cost %d", p["name"], programRoot(nodes), got, c)
		}
		if z, ok := p["fail_at_zero_milli"]; ok && int64(a.zero) != num(z) {
			t.Errorf("%s: fail at zero %d", p["name"], a.zero)
		}
	}
	a, b := ps[0].(map[string]any), ps[1].(map[string]any)
	if a["program"] != b["program"] || reflect.DeepEqual(a["witness_nodes"], b["witness_nodes"]) {
		t.Error("swapping same-typed names should move the names alone")
	}
}

func fixtureDescriptors(t *testing.T, v map[string]any) map[string]Descriptor {
	ds := map[string]Descriptor{}
	for _, e := range v["descriptors"].([]any) {
		d := e.(map[string]any)["descriptor"]
		ds[d.(map[string]any)["template"].(map[string]any)["name"].(string)] = parseValue(t, d)
	}
	return ds
}

func TestStacksAndAnnexes(t *testing.T) {
	for _, ci := range vectors3(t, "stacks.json")["cases"].([]any) {
		c := ci.(map[string]any)
		st := stackOf(t, c["stack"])
		cost, err := PrunedCost(st[0], st[1])
		if err != nil {
			t.Fatal(err)
		}
		wu := (cost + 999) / 1000
		annex, err := AnnexFor(st, wu)
		if err != nil {
			t.Fatal(err)
		}
		full := st
		annexHex := any(nil)
		if annex != nil {
			full = append(append([][]byte{}, st...), annex)
			annexHex = hex.EncodeToString(annex)
		}
		if int64(StackSize(st)) != num(c["size"]) || int64(StackBudget(st)) != num(c["budget"]) ||
			int64(cost) != num(c["cost_milli"]) || int64(wu) != num(c["cost_wu"]) || annexHex != c["annex"] ||
			int64(StackSize(full)) != num(c["final_size"]) || int64(StackBudget(full)) != num(c["final_budget"]) {
			t.Errorf("%s differs", c["name"])
		}
	}
}

func TestWalk(t *testing.T) {
	v := vectors3(t, "walk.json")
	ds := fixtureDescriptors(t, v)
	for _, ci := range v["cases"].([]any) {
		c := ci.(map[string]any)
		reads := c["reads"].(map[string]any)
		leaf, values, err := WalkStack(ds[c["descriptor"].(string)], strMap(c["params"]), strMap(c["slots"]), stackOf(t, c["stack"]))
		if _, fails := reads["fails"]; fails {
			if err == nil {
				t.Errorf("%s: read", c["name"])
			}
			continue
		}
		if err != nil || leaf != reads["leaf"] || !reflect.DeepEqual(values, reads["values"]) {
			t.Errorf("%s: %v %v %v", c["name"], leaf, values, err)
		}
	}
}

func TestContinues(t *testing.T) {
	v := vectors3(t, "continues.json")
	ds := fixtureDescriptors(t, v)
	for _, ci := range v["cases"].([]any) {
		c := ci.(map[string]any)
		var outputs []string
		for _, o := range c["outputs"].([]any) {
			outputs = append(outputs, o.(string))
		}
		got := FollowStack(ds[c["descriptor"].(string)], strMap(c["params"]), strMap(c["slots"]), stackOf(t, c["stack"]), outputs)
		next := c["next"].(map[string]any)
		if _, unknown := next["unknown"]; unknown {
			if got.Unknown == "" {
				t.Errorf("%s: followed", c["name"])
			}
			if strings.Contains(next["unknown"].(string), unitPart) && !strings.Contains(got.Unknown, unitPart) {
				t.Errorf("%s: %s", c["name"], got.Unknown)
			}
			continue
		}
		if got.Unknown != "" || int64(got.Output) != num(next["output"]) || !reflect.DeepEqual(got.Slots, strMap(next["slots"])) {
			t.Errorf("%s: %+v", c["name"], got)
		}
	}
}

// A type shared at every level is never walked as a tree: comparing two such
// types visits each pair of parts once, and a part of no width is skipped
// without descending. Here, 2^40 units against the 2^40-bit word.
func TestASharedTypeIsComparedAndSkippedInTime(t *testing.T) {
	bg := newReading()
	doubled := func(s *sType) *sType {
		for i := 0; i < 40; i++ {
			s = bg.ty('*', s, s)
		}
		return s
	}
	units, word := doubled(unitType), doubled(bg.ty('+', unitType, unitType))
	if !within(t, 5*time.Second, "narrows", func() bool { return narrows(bg, units, word) }) {
		t.Error("2^40 units do not narrow the 2^40-bit word")
	}
	unit, _ := ParseType("()")
	type read struct {
		v   any
		at  int
		err error
	}
	r := within(t, 5*time.Second, "readUnder", func() read {
		v, at, err := readUnder(unit, units, nil, 0)
		return read{v, at, err}
	})
	if r.v != nil || r.at != 0 || r.err != nil {
		t.Errorf("%v %d %v", r.v, r.at, r.err)
	}
}
