// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const repoRoot = "../.."

// contractSource is the checkout named by variable, or the fixtures in contracts/.
func contractSource(variable, fixture string) string {
	if path := os.Getenv(variable); path != "" {
		return path
	}

	return filepath.Join(repoRoot, fixture)
}

func firmwareSource() string { return contractSource("RS_KEY_SOURCE", "contracts") }

func readContract(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Git checks these files out with CRLF on Windows.
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

type documentedCommand struct {
	where string
	args  []string
}

var (
	shellFence  = regexp.MustCompile("^```(sh|bash|console)\\s*$")
	placeholder = regexp.MustCompile(`<[^>]+>`)
	// A doc line is one command, not a pipeline: keep its rsk part.
	commandTail = regexp.MustCompile(`\s+(\||;|&&|#)`)
)

// documentedCommands returns every rsk command inside a shell fence.
func documentedCommands(t *testing.T, path string) []documentedCommand {
	t.Helper()

	var (
		found   []documentedCommand
		inFence bool
		pending string
		start   int
	)

	for number, raw := range strings.Split(readContract(t, path), "\n") {
		if strings.HasPrefix(raw, "```") {
			inFence = !inFence && shellFence.MatchString(raw)
			continue
		}

		line := strings.TrimSpace(raw)

		switch {
		case !inFence:
			continue
		case pending != "":
			line, pending = pending+" "+line, ""
		case line != "rsk" && !strings.HasPrefix(line, "rsk "):
			continue
		default:
			start = number + 1
		}

		if rest, ok := strings.CutSuffix(line, `\`); ok {
			pending = strings.TrimSpace(rest)
			continue
		}

		line = commandTail.Split(line, 2)[0]
		if strings.Contains(line, "…") || strings.Contains(line, "...") {
			continue // an elision, not a command
		}

		args := splitShell(line)[1:]
		if isTemplate(args) {
			continue
		}

		for i, arg := range args {
			args[i] = placeholder.ReplaceAllString(arg, "1")
		}

		found = append(found, documentedCommand{where: filepath.Base(path) + ":" + strconv.Itoa(start), args: args})
	}

	return found
}

// isTemplate reports a placeholder before the first flag, as in "rsk <group> --help".
func isTemplate(args []string) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return false
		}

		if placeholder.FindString(arg) == arg {
			return true
		}
	}

	return false
}

// splitShell splits on spaces outside quotes, which is all the examples use.
func splitShell(line string) []string {
	var (
		args   []string
		word   strings.Builder
		quote  rune
		inWord bool
	)

	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote == 0 && (r == '\'' || r == '"'):
			quote, inWord = r, true
		case quote == 0 && (r == ' ' || r == '\t'):
			if inWord {
				args = append(args, word.String())
				word.Reset()

				inWord = false
			}
		default:
			word.WriteRune(r)

			inWord = true
		}
	}

	if inWord {
		args = append(args, word.String())
	}

	return args
}

func TestDocumentedCommandsParse(t *testing.T) {
	paths := []string{filepath.Join(repoRoot, "README.md"), filepath.Join(firmwareSource(), "README.md")}

	err := filepath.WalkDir(filepath.Join(firmwareSource(), "docs"), func(path string, _ fs.DirEntry, err error) error {
		if filepath.Ext(path) == ".md" {
			paths = append(paths, path)
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	count := 0
	production := false

	for _, path := range paths {
		for _, command := range documentedCommands(t, path) {
			count++

			if path == filepath.Join(firmwareSource(), "docs", "production.md") {
				production = true
			}

			t.Run(command.where, func(t *testing.T) {
				// Run from an empty folder: a command must not find or leave files.
				t.Chdir(t.TempDir())

				h := newHarness(t)
				if code := h.Main(t.Context(), command.args); code == 2 {
					t.Errorf("rsk %s does not parse: %s", strings.Join(command.args, " "), h.err)
				}
			})
		}
	}

	// A scanner that matches nothing would pass every case above.
	if count < 20 {
		t.Errorf("found only %d commands in the docs", count)
	}

	if !production {
		t.Error("no CLI examples found in docs/production.md")
	}
}

var dashboardHint = regexp.MustCompile(`(?:\\[nt]|\b)rsk((?: [a-z][a-z0-9-]*)+)((?:\s*\|\s*[a-z][a-z0-9-]*)*)`)

func TestDashboardHintsNameRealCommands(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(contractSource("RSK_TUI_SOURCE", "contracts/tui"), "src", "*.rs"))
	if err != nil {
		t.Fatal(err)
	}

	var hints [][]string

	for _, path := range paths {
		if strings.HasSuffix(path, "_tests.rs") {
			continue
		}

		for _, match := range dashboardHint.FindAllStringSubmatch(readContract(t, path), -1) {
			words := strings.Fields(match[1])
			hints = append(hints, words)

			// "lock enable | unlock" also names "lock unlock".
			for _, other := range strings.Fields(strings.ReplaceAll(match[2], "|", " ")) {
				hints = append(hints, append(words[:len(words)-1:len(words)-1], other))
			}
		}
	}

	if len(hints) < 10 {
		t.Errorf("found only %d hints", len(hints))
	}

	for _, hint := range hints {
		// Prose may follow a complete command, but not a group.
		command, rest, err := newHarness(t).command().Find(hint)
		if err != nil || command.HasSubCommands() && len(rest) > 0 {
			t.Errorf("rsk %s is not a command", strings.Join(hint, " "))
		}
	}
}

func rustConst(t *testing.T, path, name string) string {
	t.Helper()

	source := readContract(t, filepath.Join(firmwareSource(), "crates", path))

	match := regexp.MustCompile(`const ` + name + `: usize = ([^;]+);`).FindStringSubmatch(source)
	if match == nil {
		t.Fatalf("%s not found in %s", name, path)
	}

	return strings.TrimSpace(match[1])
}

// rustSum evaluates a constant that is a number or a sum of numbers.
func rustSum(t *testing.T, path, name string) int {
	t.Helper()

	sum := 0

	for term := range strings.SplitSeq(rustConst(t, path, name), "+") {
		value, err := strconv.Atoi(strings.TrimSpace(term))
		if err != nil {
			t.Fatalf("%s is not a plain sum: %v", name, err)
		}

		sum += value
	}

	return sum
}

func TestAttestationChainLimitMatchesTheFirmware(t *testing.T) {
	const cert, vendor = "rsk-fido/src/cert.rs", "rsk-fido/src/vendor.rs"

	store := rustSum(t, "rsk-fs/src/lib.rs", "MAX_VALUE_BYTES") - 1 - 2*rustSum(t, cert, "ATT_CHAIN_MAX_CERTS")

	mac := rustSum(t, vendor, "MAX_RAW_SUBPARA") - rustSum(t, vendor, "ATT_SUBPARA_OVERHEAD")
	if store < mac {
		t.Errorf("storage (%d) now limits the chain before the MAC buffer (%d)", store, mac)
	}

	// The third limit is checked when the firmware is built and is slack today.
	if got, want := rustConst(t, cert, "ATT_CHAIN_MAX"), "min3(CHAIN_CAP_STORE, CHAIN_CAP_MAC, CHAIN_CAP_RESPONSE)"; got != want {
		t.Errorf("ATT_CHAIN_MAX = %s, want %s", got, want)
	}

	if want := min(store, mac); attChainMax != want {
		t.Errorf("attChainMax = %d, the firmware accepts %d", attChainMax, want)
	}
}

// The published verification commands must pin what rsk flash pins.
func TestReleasePinsMatchTheFirmwareDocs(t *testing.T) {
	h := newHarness(t)
	h.tool = func([]string) execResult { return execResult{} }
	h.run(t, 0, "flash", "--dry-run", releaseDir(t, ""))

	page := func(name, command string) []string {
		text := strings.ReplaceAll(readContract(t, filepath.Join(firmwareSource(), "docs", name)), "\\\n", " ")
		for line := range strings.Lines(text) {
			if strings.HasPrefix(strings.TrimSpace(line), command) {
				return splitShell(strings.TrimSpace(strings.ReplaceAll(line, "<tag>", "v1.0.0")))
			}
		}

		t.Fatalf("%s has no %s", name, command)

		return nil
	}

	value := func(args []string, flag string) string {
		for i, arg := range args[:len(args)-1] {
			if arg == flag {
				return args[i+1]
			}
		}

		return ""
	}

	for _, check := range []struct {
		page, command string
		ran           []string
		flags         []string
	}{
		{"supply-chain.md", "cosign verify-blob", h.tools[0], []string{
			"--bundle", "--certificate-identity-regexp", "--certificate-github-workflow-ref",
			"--certificate-oidc-issuer", "--certificate-github-workflow-repository",
		}},
		{"releases.md", "cosign verify-blob", h.tools[0], []string{
			"--bundle", "--certificate-identity-regexp", "--certificate-github-workflow-ref",
			"--certificate-oidc-issuer", "--certificate-github-workflow-repository",
		}},
		{"supply-chain.md", "gh attestation verify", h.tools[1], []string{"--repo", "--signer-workflow", "--source-ref"}},
	} {
		documented := page(check.page, check.command)

		for _, flag := range check.flags {
			got, want := value(check.ran, flag), value(documented, flag)
			if flag == "--bundle" {
				got = filepath.Base(got)
			}

			if want == "" || got != want {
				t.Errorf("%s: %s %s: rsk uses %q, the docs say %q", check.page, check.command, flag, got, want)
			}
		}
	}
}
