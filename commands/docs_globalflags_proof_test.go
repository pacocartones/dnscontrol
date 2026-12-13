package commands

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// Proof only (not for upstream): every flag name and alias listed in the
// code block of documentation/commands/globalflags.md is accepted before a
// subcommand, as that page says. Each run is a fresh process.
func TestDocsProof_GlobalFlagsPage(t *testing.T) {
	data, err := os.ReadFile("../documentation/commands/globalflags.md")
	if err != nil {
		t.Fatal(err)
	}
	block := strings.SplitN(strings.SplitN(string(data), "```text\n", 2)[1], "```", 2)[0]
	re := regexp.MustCompile(`(?m)^\s+((?:--?[a-z-]+)(?:,\s*--?[a-z-]+)*)\s{2,}`)
	n := 0
	for _, m := range re.FindAllStringSubmatch(block, -1) {
		for _, flag := range strings.Split(m[1], ",") {
			flag = strings.TrimSpace(flag)
			if flag == "--help" || flag == "-h" {
				continue
			}
			n++
			cmd := exec.Command(os.Args[0], "-test.run=^TestDocsProofHelper$")
			cmd.Env = append(os.Environ(), "DOCSPROOF=1", "DOCSPROOF_ARGS="+flag+" version")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("documented global flag %q: `dnscontrol %s version` failed: %v\n%s", flag, flag, err, out)
			}
		}
	}
	if n == 0 {
		t.Fatal("no flags parsed from the page")
	}
}

func TestDocsProofHelper(t *testing.T) {
	if os.Getenv("DOCSPROOF") != "1" {
		t.Skip("helper process only")
	}
	os.Args = append([]string{"dnscontrol"}, strings.Fields(os.Getenv("DOCSPROOF_ARGS"))...)
	os.Exit(Run("test"))
}
