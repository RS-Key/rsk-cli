// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	testTag    = "refs/tags/v1.0.0"
	testSigner = "https://github.com/RS-Key/RS-Key/.github/workflows/release-build.yml"
)

// releaseTools stands in for cosign, gh and picotool.
type releaseTools struct {
	missing, fail string
	// signer, repo and ref are what the certificate records; cosign compares them.
	signer, repo, ref string
	attested          string // the ref of the provenance; "" matches any
	ghError           string
	info              string
}

func flagValue(args []string, name string) string {
	if i := slices.Index(args, name); i >= 0 {
		return args[i+1]
	}

	return ""
}

func (r releaseTools) harness(t *testing.T) *harness {
	t.Helper()

	h := newHarness(t)
	h.LookPath = func(name string) (string, error) {
		if name == r.missing {
			return "", errors.New("not found")
		}

		return name, nil
	}
	h.tool = func(args []string) execResult {
		refused := execResult{Code: 1, Stderr: args[0] + " said no\x1b[31m"}

		switch {
		case args[0] == "cosign" && r.signer != "":
			// cosign searches the certificate identity for the regular expression.
			if !regexp.MustCompile(flagValue(args, "--certificate-identity-regexp")).MatchString(r.signer+"@"+r.ref) ||
				flagValue(args, "--certificate-github-workflow-ref") != r.ref ||
				flagValue(args, "--certificate-github-workflow-repository") != r.repo {
				return refused
			}
		case args[0] == "gh" && r.ghError != "":
			return execResult{Code: 1, Stderr: r.ghError}
		case args[0] == "gh" && r.attested != "" && flagValue(args, "--source-ref") != r.attested:
			return refused
		case r.fail == args[0], r.fail == strings.Join(args[:min(2, len(args))], " "):
			return refused
		case args[0] == "picotool" && args[1] == "info" && r.info != "":
			return execResult{Stdout: r.info}
		}

		return execResult{Stdout: "RP2350"}
	}

	return h
}

// calls names the tools run, with the subcommand of picotool.
func (h *harness) calls() string {
	var out []string

	for _, args := range h.tools {
		name := args[0]
		if name == "picotool" {
			name = args[1]
		}

		out = append(out, name)
	}

	return strings.Join(out, " ")
}

func TestFlashRunsTheChecksInOrder(t *testing.T) {
	h := releaseTools{}.harness(t)
	image := releaseDir(t, "")
	dir := filepath.Dir(image)
	h.run(t, 0, "flash", image)

	want := [][]string{
		{
			"cosign", "verify-blob", "--bundle", filepath.Join(dir, bundleFile),
			"--certificate-identity-regexp", identityRegexp, "--certificate-github-workflow-ref", testTag,
			"--certificate-oidc-issuer", oidcIssuer, "--certificate-github-workflow-repository", releaseRepo,
			filepath.Join(dir, sumsFile),
		},
		{
			"gh", "attestation", "verify", image, "--repo", releaseRepo,
			"--signer-workflow", "RS-Key/RS-Key/.github/workflows/release-build.yml", "--source-ref", testTag,
		},
		{"picotool", "info"},
		{"picotool", "load", "-v", image},
		{"picotool", "reboot"},
	}
	if !slices.EqualFunc(h.tools, want, slices.Equal[[]string]) {
		t.Errorf("ran %q, want %q", h.tools, want)
	}

	h.wantOut(t, "Rekor entry checked")
	h.wantOut(t, "sha256 matches")
	h.wantOut(t, "at "+testTag+" (attestation)")
	h.wantOut(t, "rebooted into the new image")

	h.tools = nil
	h.run(t, 0, "flash", "--dry-run", image)
	h.wantOut(t, "picotool load -v")

	if h.calls() != "cosign gh" {
		t.Errorf("a dry run ran %q", h.calls())
	}
}

func TestFlashTools(t *testing.T) {
	signed := func(signer, repo, ref string) releaseTools { return releaseTools{signer: signer, repo: repo, ref: ref} }
	all := "cosign gh info load reboot"

	for name, tc := range map[string]struct {
		tools releaseTools
		calls string
		want  string // "" is success
	}{
		"signed at the tag":            {signed(testSigner, releaseRepo, testTag), all, ""},
		"signature rejected":           {releaseTools{fail: "cosign"}, "cosign", "does not verify"},
		"attestation rejected":         {releaseTools{fail: "gh"}, "cosign gh", "gh attestation verify failed"},
		"signed on a branch":           {signed(testSigner, releaseRepo, "refs/heads/main"), "cosign", "does not verify"},
		"signed at another tag":        {signed(testSigner, releaseRepo, "refs/tags/v0.9.9"), "cosign", "does not verify"},
		"signed on another host":       {signed(strings.Replace(testSigner, "github.com", "githubXcom", 1), releaseRepo, testTag), "cosign", "does not verify"},
		"signed in another repository": {signed(testSigner, "someone/RS-Key", testTag), "cosign", "does not verify"},
		"signed by the old publisher":  {signed(strings.Replace(testSigner, releaseRepo, legacyRepo, 1), legacyRepo, testTag), "cosign", "does not verify"},
		"no cosign":                    {releaseTools{missing: "cosign"}, "", "cosign not found"},
		"no gh":                        {releaseTools{missing: "gh"}, "cosign info load reboot", ""},
		"no picotool":                  {releaseTools{missing: "picotool"}, "cosign gh", "picotool not found"},
		"provenance at the tag":        {releaseTools{attested: testTag}, all, ""},
		"provenance of a branch":       {releaseTools{attested: "refs/heads/main"}, "cosign gh", "gh attestation verify failed"},
		"provenance of another tag":    {releaseTools{attested: "refs/tags/v0.9.9"}, "cosign gh", "gh attestation verify failed"},
		"gh is too old":                {releaseTools{ghError: "unknown flag: --source-ref\n\nUsage:"}, "cosign gh", "upgrade the GitHub CLI"},
		"two boards":                   {releaseTools{info: "Multiple RP-series devices: RP2350 RP2350"}, "cosign gh info", "more than one RP-series device"},
		"the write fails":              {releaseTools{fail: "picotool load"}, "cosign gh info load", "picotool load"},
		"the reboot fails":             {releaseTools{fail: "picotool reboot"}, all, "written, but `picotool reboot` failed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := tc.tools.harness(t)
			h.run(t, min(len(tc.want), 1), "flash", releaseDir(t, ""))
			h.wantErr(t, tc.want)

			switch {
			case tc.tools.fail == "cosign":
				h.wantErr(t, "cosign said no")
			case tc.tools.missing == "cosign":
				h.wantErr(t, "https://docs.sigstore.dev/")
			case tc.tools.missing == "gh":
				h.wantErr(t, "provenance was NOT checked")
			case tc.tools.ghError != "":
				h.wantErr(t, testTag)

				if strings.Contains(h.err.String(), "verify failed") {
					t.Error("reported an outdated tool as a verification failure")
				}
			}

			if h.calls() != tc.calls {
				t.Errorf("ran %q, want %q", h.calls(), tc.calls)
			}

			if strings.Contains(h.out.String(), "rebooted into") != (tc.want == "") {
				t.Errorf("stdout = %s", h.out)
			}

			if strings.Contains(h.err.String(), "\x1b") {
				t.Error("a tool's escape reached the terminal")
			}
		})
	}
}

func TestFlashReleaseFiles(t *testing.T) {
	digest := strings.Repeat("1", 64)
	edit := func(name string, change func(string) string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			path := filepath.Join(dir, name)

			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			if err := os.WriteFile(path, []byte(change(string(data))), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	add := func(line string) func(string) string { return func(s string) string { return s + line + "\n" } }
	remove := func(name string) func(t *testing.T, dir string) {
		return func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}

	for name, tc := range map[string]struct {
		change func(t *testing.T, dir string)
		calls  string
		want   string
	}{
		"image changed":    {edit("rs-key-v1.0.0-std.uf2", add("x")), "cosign", "is not the"},
		"image not listed": {edit(sumsFile, func(s string) string { return strings.Replace(s, "-std", "-other", 1) }), "cosign", "lists no rs-key-v1.0.0-std.uf2"},
		"two digests":      {edit(sumsFile, add(digest+" *rs-key-v1.0.0-std.uf2")), "cosign", "twice"},
		"no sums":          {remove(sumsFile), "", sumsFile + " not found"},
		"no bundle":        {remove(bundleFile), "", bundleFile + " not found"},
		"no image":         {remove("rs-key-v1.0.0-std.uf2"), "", "no such image"},
		"no tag":           {edit(sumsFile, func(s string) string { return strings.Replace(s, "sbom", "other", 1) }), "", "names no release tag"},
		"two tags":         {edit(sumsFile, add(digest+"  ./rs-key-v0.9.9-sbom.cdx.json")), "", "more than one release tag (v0.9.9, v1.0.0)"},
	} {
		for _, missing := range []string{"", "gh"} {
			h := releaseTools{missing: missing}.harness(t)
			image := releaseDir(t, "")
			tc.change(t, filepath.Dir(image))
			h.run(t, 1, "flash", image)
			h.wantErr(t, tc.want)

			if strings.Contains(tc.want, "not found") {
				h.wantErr(t, "--local-build")
			}

			if h.calls() != tc.calls {
				t.Errorf("%s: ran %q, want %q", name, h.calls(), tc.calls)
			}
		}
	}
}

// A tag may carry a dash, or even the SBOM suffix itself.
func TestReleaseTag(t *testing.T) {
	for _, tag := range []string{"v1.0.0", "v1.0.0-rc1", "v1.2.3-sbom"} {
		got, err := releaseTag([]sumsEntry{{"0", "rs-key-" + tag + "-std.uf2"}, {"0", "rs-key-" + tag + "-sbom.cdx.json"}})
		if got != tag || err != nil {
			t.Errorf("%s: got %q, %v", tag, got, err)
		}

		image := releaseDir(t, "")
		sums := filepath.Join(filepath.Dir(image), sumsFile)

		contents := strings.Replace(readContract(t, sums), "v1.0.0-sbom", tag+"-sbom", 1)
		if err := os.WriteFile(sums, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}

		ref := "refs/tags/" + tag
		h := releaseTools{signer: testSigner, repo: releaseRepo, ref: ref, attested: ref}.harness(t)
		h.run(t, 0, "flash", image)

		if h.calls() != "cosign gh info load reboot" {
			t.Errorf("%s: ran %q", tag, h.calls())
		}
	}
}

func TestFlashArchivedRelease(t *testing.T) {
	for _, bundle := range []string{bundleFile, legacyBundleFile} {
		image := releaseDir(t, "")
		sums := filepath.Join(filepath.Dir(image), sumsFile)

		if err := os.Rename(filepath.Join(filepath.Dir(image), bundleFile), filepath.Join(filepath.Dir(image), bundle)); err != nil {
			t.Fatal(err)
		}

		digest, err := sha256File(sums)
		if err != nil {
			t.Fatal(err)
		}

		entry := legacyReleases["v0.4.5"]
		entry.sums, entry.commit = digest, strings.Repeat("a", 40)
		legacyReleases["v1.0.0"] = entry

		t.Cleanup(func() { delete(legacyReleases, "v1.0.0") })

		h := releaseTools{signer: strings.Replace(testSigner, releaseRepo, legacyRepo, 1), repo: legacyRepo, ref: testTag}.harness(t)
		h.run(t, 0, "flash", "--dry-run", image)

		if gh := h.tools[1]; flagValue(gh, "--source-digest") != entry.commit || flagValue(gh, "--repo") != legacyRepo ||
			flagValue(gh, "--signer-workflow") != legacyRepo+"/.github/workflows/release-build.yml" {
			t.Errorf("gh is not pinned to the archived release: %q", gh)
		}

		data, err := os.ReadFile(sums)
		if err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(sums, append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}

		h.tools = nil
		h.run(t, 1, "flash", "--dry-run", image)
		h.wantErr(t, "does not match the archived release")

		if len(h.tools) != 0 {
			t.Errorf("ran %q", h.calls())
		}
	}
}

func TestFlashLocalBuild(t *testing.T) {
	image := writeTemp(t, "firmware.uf2", []byte("image"))
	h := releaseTools{}.harness(t)
	h.run(t, 1, "flash", image)
	h.wantErr(t, "--local-build")

	if len(h.tools) != 0 {
		t.Errorf("ran %q", h.calls())
	}

	h.run(t, 0, "flash", "--local-build", image)
	h.wantErr(t, "nothing checked")

	if h.calls() != "info load reboot" {
		t.Errorf("ran %q", h.calls())
	}
}
