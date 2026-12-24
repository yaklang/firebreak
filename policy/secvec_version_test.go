package policy

import (
	"os"
	"strings"
	"testing"
)

// The version in stored events and builtin model IDs must agree with the
// shipped dependency, including builds where HTTP observation is disabled.
func TestSecVecVersionMatchesModule(t *testing.T) {
	data, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "require "))
		if len(fields) >= 2 && fields[0] == "github.com/yaklang/secvec" {
			if fields[1] != "v"+SecVecVersion || SecVecBuiltin != "builtin-"+fields[1] {
				t.Fatalf("dependency %s, event version %s, model %s", fields[1], SecVecVersion, SecVecBuiltin)
			}
			return
		}
	}
	t.Fatal("missing SecVec dependency")
}
