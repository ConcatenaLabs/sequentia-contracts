//go:build unix

package sequentiaaddress

// The hostile vectors (docs/descriptor-vectors/hostile.json): inputs at each
// stated limit and one past it, and the combinations of limits that cost a
// reading most. Each case runs in a child process of this test binary, under
// the shell's `ulimit -v` (the file's memory limit) and killed at its time
// limit, so that a blow-up is a failed test and not a stuck or killed run.
// Each case's steps and the deepest its gauge stood are pinned in
// hostile_counts.json beside this file: a charge or a gauge entry taken out of
// the reader changes a count, and fails the test. HOSTILE_RECORD=1 rewrites
// the file after a change meant to move them.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func hostileVectors(t *testing.T) map[string]any {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "descriptor-vectors", "hostile.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// hostileAnswer is this reader's answer to one case.
func hostileAnswer(kind string, c map[string]any) map[string]any {
	refused := func(err error) map[string]any { return map[string]any{"refused": err.Error()} }
	switch kind {
	case "types":
		ty, err := ParseType(c["type"].(string))
		if err != nil {
			return refused(err)
		}
		return map[string]any{"leaves": leafCount(newReading(), ty)}
	case "programs":
		b, _ := base64.StdEncoding.DecodeString(c["program"].(string))
		bg := newReading()
		defer bg.finish()
		var out map[string]any
		err := func() (err error) {
			defer guard(&err)
			nodes, err := decodeProgramB(bg, b, false)
			if err != nil {
				return err
			}
			cp, err := costProgramB(bg, nodes)
			if err != nil {
				return err
			}
			briefs := []any{}
			for _, n := range witnessNodeList(nodes) {
				briefs = append(briefs, structureBrief(bg, n.target))
			}
			out = map[string]any{"cmr": programRoot(nodes), "cost_milli": costMilli(bg, cp), "witness_nodes": briefs}
			return nil
		}()
		if err != nil {
			return refused(err)
		}
		return out
	case "files":
		if _, err := ParseDescriptor([]byte(c["text"].(string))); err != nil {
			return refused(err)
		}
		return map[string]any{"read": true}
	case "descriptors", "spends":
		raw, _ := json.Marshal(c["descriptor"])
		d, err := ParseDescriptor(raw)
		if err != nil {
			return refused(err)
		}
		if kind == "descriptors" {
			return map[string]any{"read": true}
		}
		var stack [][]byte
		for _, h := range c["stack"].([]any) {
			b, _ := hex.DecodeString(h.(string))
			stack = append(stack, b)
		}
		leaf, values, err := WalkStack(d, map[string]string{}, map[string]string{}, stack)
		if err != nil {
			return map[string]any{"fails": err.Error()}
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(values)
		sum := sha256.Sum256(bytes.TrimRight(buf.Bytes(), "\n"))
		return map[string]any{"leaf": leaf, "values_sha256": hex.EncodeToString(sum[:])}
	case "pruned":
		program, _ := base64.StdEncoding.DecodeString(c["program"].(string))
		witness, _ := hex.DecodeString(c["witness"].(string))
		cost, err := PrunedCost(witness, program)
		if err != nil {
			return refused(err)
		}
		return map[string]any{"cost_milli": cost}
	case "words":
		bg := newReading()
		defer bg.finish()
		w := bg.ty('+', unitType, unitType)
		for i := 0; i < int(c["log"].(float64)); i++ {
			w = bg.ty('*', w, w)
		}
		return map[string]any{"brief": structureBrief(bg, w)}
	}
	panic("no kind " + kind)
}

// hostileAgrees: a refusal holds the vector's phrase; anything else is equal
// field by field (as JSON).
func hostileAgrees(got, want map[string]any) bool {
	for _, k := range []string{"refused", "fails"} {
		if w, ok := want[k]; ok {
			g, ok := got[k].(string)
			return ok && strings.Contains(g, w.(string))
		}
	}
	for k, w := range want {
		a, _ := json.Marshal(got[k])
		b, _ := json.Marshal(w)
		if !bytes.Equal(a, b) {
			return false
		}
	}
	return true
}

// TestHostileCase is run by TestHostileVectors in a child process: it answers
// the case HOSTILE_CASE names ("kind index") on one line, and its counts on
// another.
func TestHostileCase(t *testing.T) {
	which := os.Getenv("HOSTILE_CASE")
	if which == "" {
		return
	}
	kind, i, _ := strings.Cut(which, " ")
	n, _ := strconv.Atoi(i)
	c := hostileVectors(t)[kind].([]any)[n].(map[string]any)
	out, _ := json.Marshal(hostileAnswer(kind, c))
	fmt.Printf("HOSTILE-ANSWER %s\n", out)
	fmt.Printf("HOSTILE-COUNTS %d %d\n", mostSteps.Load(), deepestWritten.Load())
}

// hostileRun answers a case in a child process under the file's limits: the
// answer and its counts, or nil and why it gave none.
func hostileRun(t *testing.T, v map[string]any, kind string, i int) (map[string]any, []int, string) {
	limits := v["limits"].(map[string]any)
	secs := time.Duration(limits["seconds"].(float64)) * time.Second
	kib := int(limits["memory_mb"].(float64)) * 1024
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), secs)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c",
		fmt.Sprintf("ulimit -v %d && exec \"$0\" -test.run='^TestHostileCase$'", kib), exe)
	cmd.Env = append(os.Environ(), fmt.Sprintf("HOSTILE_CASE=%s %d", kind, i))
	out, err := cmd.Output()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, nil, fmt.Sprintf("no answer within %s", secs)
	}
	var got map[string]any
	var counts []int
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "HOSTILE-ANSWER "); ok {
			_ = json.Unmarshal([]byte(rest), &got)
		}
		if rest, ok := strings.CutPrefix(line, "HOSTILE-COUNTS "); ok {
			for _, f := range strings.Fields(rest) {
				n, _ := strconv.Atoi(f)
				counts = append(counts, n)
			}
		}
	}
	if got == nil {
		return nil, nil, fmt.Sprintf("no answer (%v): over %d MB?", err, kib/1024)
	}
	return got, counts, ""
}

var hostileKinds = []string{"types", "programs", "descriptors", "files", "spends", "pruned", "words"}

func TestHostileVectors(t *testing.T) {
	v := hostileVectors(t)
	counts := map[string][]int{}
	most, mostName := 0, ""
	for _, kind := range hostileKinds {
		for i, ci := range v[kind].([]any) {
			c := ci.(map[string]any)
			label := c["name"]
			if label == nil {
				label = fmt.Sprintf("log %v", c["log"])
			}
			name := fmt.Sprintf("%s: %v", kind, label)
			want, _ := c["answer"].(map[string]any)
			switch kind {
			case "types":
				if r, ok := c["refused"]; ok {
					want = map[string]any{"refused": r}
				} else {
					want = map[string]any{"leaves": c["leaves"]}
				}
			case "words":
				want = map[string]any{"brief": c["brief"]}
			}
			got, n, fail := hostileRun(t, v, kind, i)
			if got == nil {
				t.Errorf("%s: %s", name, fail)
				continue
			}
			if !hostileAgrees(got, want) {
				t.Errorf("%s: %v, not %v", name, got, want)
			}
			if a, _ := json.Marshal(got); strings.Contains(string(a), "steps, over the limit of") {
				t.Errorf("%s: refused by the allowance, which only a stated limit should do", name)
			}
			counts[name] = n
			if n[0] > most {
				most, mostName = n[0], name
			}
		}
	}
	t.Logf("most steps of any case: %d (%s); allowance %d", most, mostName, allowance)
	if 2*most > allowance {
		t.Errorf("a case takes %d steps, more than half the allowance", most)
	}
	path := "hostile_counts.json"
	if os.Getenv("HOSTILE_RECORD") != "" {
		out, _ := json.MarshalIndent(counts, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pinned map[string][]int
	if err := json.Unmarshal(raw, &pinned); err != nil {
		t.Fatal(err)
	}
	for name, n := range counts {
		if !reflect.DeepEqual(pinned[name], n) {
			t.Errorf("counts moved: %s: %v, pinned %v", name, n, pinned[name])
		}
	}
}
