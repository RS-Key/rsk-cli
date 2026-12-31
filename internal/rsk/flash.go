// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	sumsFile         = "SHA256SUMS"
	bundleFile       = "SHA256SUMS.sigstore.json"
	legacyBundleFile = "SHA256SUMS.cosign.bundle"
	releaseRepo      = "RS-Key/RS-Key"
	legacyRepo       = "TheMaxMur/RS-Key"
	oidcIssuer       = "https://token.actions.githubusercontent.com"
	identityRegexp   = `^https://github\.com/RS-Key/RS-Key/\.github/workflows/release-build\.yml@refs/tags/v.*$`
)

var (
	sumsLine = regexp.MustCompile(`^([0-9a-fA-F]{64}) [ *](?:\./)?(.+)$`)
	// sbomName is the one asset name with a fixed suffix after the tag.
	sbomName = regexp.MustCompile(`^rs-key-(.+)-sbom\.cdx\.json$`)
)

type sumsEntry struct{ digest, name string }

func readSums(path string) ([]sumsEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, die("cannot read %s: %v", sumsFile, err)
	}
	defer func() { _ = f.Close() }()

	var entries []sumsEntry

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if m := sumsLine.FindStringSubmatch(strings.TrimRight(scanner.Text(), "\r")); m != nil {
			entries = append(entries, sumsEntry{strings.ToLower(m[1]), m[2]})
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, die("cannot read %s: %v", sumsFile, err)
	}

	return entries, nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", die("cannot read %v", err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", die("cannot read %v", err)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func listedDigest(entries []sumsEntry, name string) (string, error) {
	found := map[string]bool{}

	for _, e := range entries {
		if e.name == name {
			found[e.digest] = true
		}
	}

	switch digests := slices.Collect(maps.Keys(found)); len(digests) {
	case 0:
		return "", die("%s lists no %s: a release image keeps its published name; not flashing", sumsFile, sanitize(name))
	case 1:
		return digests[0], nil
	default:
		return "", die("%s lists %s twice with different digests; not flashing", sumsFile, sanitize(name))
	}
}

// releaseTag reads the tag SHA256SUMS names its release by. Reading it before the
// signature check is sound: the signature covers this file.
func releaseTag(entries []sumsEntry) (string, error) {
	found := map[string]bool{}

	for _, e := range entries {
		if m := sbomName.FindStringSubmatch(e.name); m != nil {
			found[m[1]] = true
		}
	}

	switch tags := slices.Sorted(maps.Keys(found)); len(tags) {
	case 0:
		return "", die("%s lists no rs-key-<tag>-sbom.cdx.json, so it names no release tag "+
			"to check the signature and the provenance at; not flashing", sumsFile)
	case 1:
		return tags[0], nil
	default:
		return "", die("%s names more than one release tag (%s); not flashing", sumsFile, sanitizeJoin(tags))
	}
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func said(r execResult) string {
	text := r.Stderr
	if text == "" {
		text = r.Stdout
	}

	return sanitize(strings.TrimSpace(text))
}

// verifyRelease checks the signature, the checksum and, when gh is installed, the
// build provenance.
func (a *App) verifyRelease(ctx context.Context, uf2 string) error {
	dir, name := filepath.Split(uf2)
	shown := sanitize(name)
	sums, bundle := filepath.Join(dir, sumsFile), filepath.Join(dir, bundleFile)

	var (
		entries []sumsEntry
		tag     string
		err     error
	)

	if isFile(sums) {
		if entries, err = readSums(sums); err != nil {
			return err
		}

		if tag, err = releaseTag(entries); err != nil {
			return err
		}
	}

	archived, legacy := legacyReleases[tag]
	if legacy && !isFile(bundle) {
		bundle = filepath.Join(dir, legacyBundleFile)
	}

	var missing []string

	for _, path := range []string{sums, bundle} {
		if !isFile(path) {
			missing = append(missing, filepath.Base(path))
		}
	}

	if len(missing) > 0 {
		return die("%s not found beside %s. A release image is checked against the %s and %s "+
			"published with it: download them from the same release. An image you built yourself "+
			"has neither: pass --local-build", strings.Join(missing, " and "), shown, sumsFile, bundleFile)
	}

	cosign, err := a.LookPath("cosign")
	if err != nil {
		return die("cosign not found. It checks the release signature, and nothing is flashed " +
			"unchecked. Install it (https://docs.sigstore.dev/; `brew install cosign` or " +
			"`nix shell nixpkgs#cosign`) and run this again")
	}

	ref, repo := "refs/tags/"+tag, releaseRepo

	var source []string

	if legacy {
		digest, err := sha256File(sums)
		if err != nil {
			return err
		}

		if digest != archived.sums {
			return die("%s does not match the archived release %s; not flashing", sumsFile, tag)
		}

		repo = legacyRepo
		source = []string{"--source-digest", archived.commit}
	}

	workflow := repo + "/.github/workflows/release-build.yml"

	r := a.Exec(ctx, cosign, "verify-blob",
		"--bundle", bundle,
		"--certificate-identity-regexp", strings.ReplaceAll(identityRegexp, releaseRepo, repo),
		"--certificate-github-workflow-ref", ref,
		"--certificate-oidc-issuer", oidcIssuer,
		"--certificate-github-workflow-repository", repo,
		sums)
	if r.Code != 0 {
		return die("the signature on %s does not verify, so neither does anything it lists; not flashing.\n%s",
			sumsFile, said(r))
	}

	a.printf("%s: signed by %s at %s in a run of %s, Rekor entry checked ✓\n", sumsFile, workflow, sanitize(ref), repo)

	want, err := listedDigest(entries, name)
	if err != nil {
		return err
	}

	got, err := sha256File(uf2)
	if err != nil {
		return err
	}

	if got != want {
		return die("%s: sha256 %s is not the %s that %s lists; not flashing", shown, got, want, sumsFile)
	}

	a.printf("%s: sha256 matches %s ✓\n", shown, sumsFile)

	gh, err := a.LookPath("gh")
	if err != nil {
		a.notef("warning: gh not found, so the build provenance was NOT checked (gh " +
			"attestation verify). The signature and the checksum above passed; install " +
			"the GitHub CLI to check the provenance too.")

		return nil
	}

	args := append([]string{"attestation", "verify", uf2, "--repo", repo, "--signer-workflow", workflow}, source...)

	r = a.Exec(ctx, gh, append(args, "--source-ref", ref)...)
	if r.Code != 0 && strings.Contains(r.Stderr+r.Stdout, "unknown flag: --source-ref") {
		return die("this gh predates `gh attestation verify --source-ref`, which pins the "+
			"provenance to %s: upgrade the GitHub CLI; not flashing", sanitize(ref))
	}

	if r.Code != 0 {
		return die("%s: gh attestation verify failed; not flashing.\n%s", shown, said(r))
	}

	a.printf("%s: built by %s at %s (attestation) ✓\n", shown, workflow, sanitize(ref))

	return nil
}

func expandHome(path string) string {
	if path != "~" && !strings.HasPrefix(path, "~/") {
		return path
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}

	return filepath.Join(home, path[1:])
}

func (a *App) flash(ctx context.Context, image string, dryRun, localBuild bool) error {
	uf2, err := filepath.Abs(expandHome(image))
	if err != nil {
		return err
	}

	if !isFile(uf2) {
		return die("%s: no such image", sanitize(image))
	}

	if localBuild {
		a.notef("warning: --local-build: nothing checked that this image is an RS-Key " +
			"release (no signature, no checksum, no provenance). Flash only an image " +
			"you built yourself.")
	} else if err := a.verifyRelease(ctx, uf2); err != nil {
		return err
	}

	if dryRun {
		a.printf("dry-run: would run\n   picotool load -v %s\n   picotool reboot\n", sanitize(uf2))
		return nil
	}

	if _, err := a.LookPath("picotool"); err != nil {
		return die("picotool not found: it writes the image over BOOTSEL")
	}

	if err := a.requireBootsel(ctx); err != nil {
		return err
	}

	a.println("loading (picotool load -v) …")

	if _, err := a.picotool(ctx, "load", "-v", uf2); err != nil {
		return err
	}

	a.println("written and read back ✓")

	if r := a.Exec(ctx, "picotool", "reboot"); r.Code != 0 {
		return die("the image is written, but `picotool reboot` failed: unplug and replug the board")
	}

	a.println("rebooted into the new image ✓")

	return nil
}
