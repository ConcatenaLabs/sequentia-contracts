// Reaches the version 3 reader from Go through the command-line reader:
// `seqc descriptor call` takes one JSON request on stdin and writes its JSON
// answer (docs/descriptor.md, Reading version 3 from other languages).
//
//	go run examples/reader.go [path to seqc]
//
// Reads templates/one_key/descriptor.v3.json, derives its first vector's
// address, and walks the first spend of docs/descriptor-vectors/walk.json,
// checking each answer against the vectors.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
)

var seqc = "seqc"

func call(request map[string]any) map[string]any {
	in, _ := json.Marshal(request)
	cmd := exec.Command(seqc, "descriptor", "call")
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	if err != nil {
		panic(err)
	}
	var answer map[string]any
	if err := json.Unmarshal(out, &answer); err != nil {
		panic(err)
	}
	return answer
}

func load(path string, v any) {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		panic(err)
	}
}

func verdict(ok bool) string {
	if ok {
		return "agrees"
	}
	return "DIFFERS"
}

func main() {
	if len(os.Args) > 1 {
		seqc = os.Args[1]
	}
	text, err := os.ReadFile("templates/one_key/descriptor.v3.json")
	if err != nil {
		panic(err)
	}
	fmt.Println("read:", call(map[string]any{"op": "read", "descriptor": string(text)}))
	var vectors struct {
		Addresses []map[string]any `json:"addresses"`
	}
	load("templates/one_key/vectors.v3.json", &vectors)
	v := vectors.Addresses[0]
	// The address takes the prefix of the caller's network, here the testnet's.
	derived := call(map[string]any{"op": "derive", "descriptor": string(text), "params": v["params"], "slots": v["slots"], "hrp": "tb"})
	established := derived["established"].(map[string]any)
	fmt.Println("derive:", established["address"], verdict(established["script_pubkey"] == v["script_pubkey"]))

	var walks struct {
		Descriptors []struct {
			Descriptor map[string]any `json:"descriptor"`
		} `json:"descriptors"`
		Cases []map[string]any `json:"cases"`
	}
	load("docs/descriptor-vectors/walk.json", &walks)
	c := walks.Cases[0]
	var descriptor []byte
	for _, d := range walks.Descriptors {
		if d.Descriptor["template"].(map[string]any)["name"] == c["descriptor"] {
			descriptor, _ = json.Marshal(d.Descriptor)
		}
	}
	read := call(map[string]any{"op": "walk", "descriptor": string(descriptor), "params": c["params"],
		"slots": c["slots"], "stack": c["stack"]})
	// What the spend established, put back under the names the template
	// gives its leaves and witnesses (labels: the claimed part of the answer).
	claimed := read["claimed"].(map[string]any)
	established := read["established"].(map[string]any)
	leafLabels := claimed["leaf_labels"].([]any)
	witnessLabels := claimed["witness_labels"].([]any)
	values := map[string]any{}
	for _, v := range established["values"].([]any) {
		w := v.(map[string]any)
		values[witnessLabels[int(w["witness"].(float64))].(string)] = w["value"]
	}
	named := map[string]any{
		"leaf":   leafLabels[int(established["leaf"].(map[string]any)["position"].(float64))],
		"values": values,
	}
	fmt.Println("walk:", named, verdict(reflect.DeepEqual(named, c["reads"])))
}
