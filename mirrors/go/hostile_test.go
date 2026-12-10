//go:build unix

package sequentiaaddress

// The hostile vectors (docs/descriptor-vectors/hostile.json): inputs built to
// make a reader's work outgrow what it was given. Each case runs in a child
// process of this test binary, under the shell's `ulimit -v` (the file's
// memory limit) and killed at its time limit, so that a blow-up is a failed
// test and not a stuck or killed run.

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
		return map[string]any{"leaves": leafCount(ty)}
	case "programs":
		b, _ := base64.StdEncoding.DecodeString(c["program"].(string))
		nodes, err := decodeProgram(b, nil)
		if err != nil {
			return refused(err)
		}
		cp, err := costProgram(nodes)
		if err != nil {
			return refused(err)
		}
		briefs := []any{}
		for _, n := range witnessNodeList(nodes) {
			briefs = append(briefs, structureBrief(n.target))
		}
		return map[string]any{"cmr": programRoot(nodes), "cost_milli": costMilli(cp), "witness_nodes": briefs}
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
		w := internType('+', unitType, unitType)
		for i := 0; i < int(c["log"].(float64)); i++ {
			w = internType('*', w, w)
		}
		return map[string]any{"brief": structureBrief(w)}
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
// the case HOSTILE_CASE names ("kind index") on one line.
func TestHostileCase(t *testing.T) {
	which := os.Getenv("HOSTILE_CASE")
	if which == "" {
		return
	}
	kind, i, _ := strings.Cut(which, " ")
	n, _ := strconv.Atoi(i)
	c := hostileVectors(t)[kind].([]any)[n].(map[string]any)
	for _, off := range strings.Split(os.Getenv("HOSTILE_OFF"), ",") {
		if off != "" {
			limitsOff[off] = true
		}
	}
	out, _ := json.Marshal(hostileAnswer(kind, c))
	fmt.Printf("HOSTILE-ANSWER %s\n", out)
	fmt.Printf("HOSTILE-STEPS %d\n", mostSteps.Load())
}

// hostileRun answers a case in a child process under the file's limits, with
// one stated limit switched off when off is set: the answer and the most
// steps its readings took, or nil when it gave none.
func hostileRun(t *testing.T, v map[string]any, kind string, i int, off string) (map[string]any, int, string) {
	limits := v["limits"].(map[string]any)
	secs := time.Duration(limits["seconds"].(float64)) * time.Second
	if off != "" {
		secs = hostileOffSeconds
	}
	kib := int(limits["memory_mb"].(float64)) * 1024
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), secs)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c",
		fmt.Sprintf("ulimit -v %d && exec \"$0\" -test.run='^TestHostileCase$'", kib), exe)
	cmd.Env = append(os.Environ(), fmt.Sprintf("HOSTILE_CASE=%s %d", kind, i), "HOSTILE_OFF="+off)
	out, err := cmd.Output()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, 0, fmt.Sprintf("no answer within %s", secs)
	}
	var got map[string]any
	steps := 0
	for _, line := range strings.Split(string(out), "\n") {
		if rest, ok := strings.CutPrefix(line, "HOSTILE-ANSWER "); ok {
			_ = json.Unmarshal([]byte(rest), &got)
		}
		if rest, ok := strings.CutPrefix(line, "HOSTILE-STEPS "); ok {
			steps, _ = strconv.Atoi(rest)
		}
	}
	if got == nil {
		return nil, 0, fmt.Sprintf("no answer (%v): over %d MB?", err, kib/1024)
	}
	return got, steps, ""
}

// hostileOffSeconds is the time a case run with a stated limit off is given:
// the step budget stops a runaway only after as many steps as four of the
// largest honest readings take.
const hostileOffSeconds = 120 * time.Second

// hostileHeld is what stops each limit's vector in this reader when the
// limit is off: the step budget, the depth gauge, or nothing at all ("": it
// is read in bounded time, nothing growing with what the limit bounds). A
// case whose reading is bounded by its witness bits may also be read whole
// with leaves and nodes off; the child process's limits are the bound.
var hostileHeld = map[string]string{
	"leaves,nodes": "steps, over the limit of",
	"nodes":  "steps, over the limit of",
	"levels": "levels, over the limit of 64",
	"depth":  "",
	"width":  "",
}

func TestEachLimitSwitchedOffIsHeld(t *testing.T) {
	v := hostileVectors(t)
	for _, kind := range []string{"types", "programs", "spends"} {
		for i, ci := range v[kind].([]any) {
			c := ci.(map[string]any)
			off, ok := c["limit"].(string)
			if !ok {
				continue
			}
			got, _, fail := hostileRun(t, v, kind, i, off)
			if got == nil {
				t.Errorf("%s %v (%s off): %s", kind, c["name"], off, fail)
				continue
			}
			msg := fmt.Sprint(got["refused"], got["fails"])
			_, read := got["leaf"]
			read = read && off == "leaves,nodes"
			if held := hostileHeld[off]; held != "" && !read && !strings.Contains(msg, held) {
				t.Errorf("%s %v (%s off): %v", kind, c["name"], off, got)
			}
			t.Logf("%s off, %v: %v", off, c["name"], got)
		}
	}
}

func TestHostileVectors(t *testing.T) {
	v := hostileVectors(t)
	most := 0
	for _, kind := range []string{"types", "programs", "descriptors", "spends", "pruned", "words"} {
		for i, ci := range v[kind].([]any) {
			c := ci.(map[string]any)
			name := fmt.Sprintf("%s %v", kind, c["name"])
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
			got, steps, fail := hostileRun(t, v, kind, i, "")
			if got == nil {
				t.Errorf("%s: %s", name, fail)
				continue
			}
			if !hostileAgrees(got, want) {
				t.Errorf("%s: %v, not %v", name, got, want)
			}
			if !strings.Contains(fmt.Sprint(want["refused"], want["fails"]), "over the limit") && steps > most {
				most = steps
			}
		}
	}
	t.Logf("most steps of a vector within the stated limits: %d; budget %d", most, stepBudget)
	if 4*most > stepBudget {
		t.Errorf("a vector within the limits takes %d steps, more than a quarter of the budget", most)
	}
}
