package releasepkg

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

var inlineLink = regexp.MustCompile(`\[[^\]\n]*\]\(([^)\n]+)\)`)

const maxPlanningLinks = 256

func markdownAnchors(body []byte) map[string]bool {
	anchors := make(map[string]bool)
	fence := ""
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			if fence == "" {
				fence = line[:3]
			} else if strings.HasPrefix(line, fence) {
				fence = ""
			}
			continue
		}
		if fence != "" || !strings.HasPrefix(line, "#") {
			continue
		}
		title := strings.TrimLeft(line, "#")
		if !strings.HasPrefix(title, " ") {
			continue
		}
		var slug strings.Builder
		for _, r := range strings.ToLower(strings.TrimSpace(title)) {
			switch {
			case unicode.IsLetter(r), unicode.IsDigit(r), r == '-', r == '_':
				slug.WriteRune(r)
			case unicode.IsSpace(r):
				slug.WriteByte('-')
			}
		}
		base := slug.String()
		anchor := base
		for suffix := 1; anchors[anchor]; suffix++ {
			anchor = fmt.Sprintf("%s-%d", base, suffix)
		}
		anchors[anchor] = true
	}
	return anchors
}

// This intentionally checks the canonical plan's inline-link convention, not
// arbitrary CommonMark or a recursive documentation crawl.
func checkPlanningLinks(root *os.Root) error {
	body, err := read(root, "REFACTORING.md", maxOperatorBytes)
	if err != nil {
		return err
	}
	links := inlineLink.FindAllSubmatch(body, maxPlanningLinks+1)
	if len(links) == 0 || len(links) > maxPlanningLinks {
		return fmt.Errorf("canonical plan must have 1..%d bounded inline links", maxPlanningLinks)
	}
	for _, link := range links {
		target, err := url.Parse(string(link[1]))
		if err != nil {
			return err
		}
		if target.Scheme == "https" || target.Scheme == "http" {
			continue
		}
		if target.Scheme != "" || target.Host != "" || target.RawQuery != "" {
			return fmt.Errorf("unsupported canonical link %s", link[1])
		}
		name := target.Path
		if name == "" {
			name = "REFACTORING.md"
		}
		info, err := root.Stat(name)
		if err != nil {
			return fmt.Errorf("canonical link %s: %w", link[1], err)
		}
		if target.Fragment == "" {
			continue
		}
		if !info.Mode().IsRegular() || !strings.HasSuffix(name, ".md") {
			return fmt.Errorf("canonical anchor target %s is not a Markdown file", name)
		}
		destination, err := read(root, name, maxOperatorBytes)
		if err != nil {
			return err
		}
		if !markdownAnchors(destination)[target.Fragment] {
			return fmt.Errorf("canonical link %s has a missing anchor", link[1])
		}
	}
	return nil
}

func TestCanonicalPlanningLinksAndStableAnchors(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	defer closePackageFixture(t, root)
	if checkErr := checkPlanningLinks(root); checkErr != nil {
		t.Fatal(checkErr)
	}
	body, err := read(root, "REFACTORING.md", maxOperatorBytes)
	if err != nil {
		t.Fatal(err)
	}
	anchors := markdownAnchors(body)
	for _, anchor := range []string{
		"as-built-structure-and-decisions",
		"phase-2--correct-identity-mapping-f1",
		"f6--p1-offline-checks-do-not-close-release-qualification",
		"phase-9--cover-critical-owners-before-further-extraction-q7",
		"phase-10--establish-and-enforce-capacity-ownership-q8",
	} {
		if !anchors[anchor] {
			t.Fatal("stable operator link removed", anchor)
		}
	}
}

func TestPlanningLinkFailures(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "guide.md"), []byte("# A guide\n\n```text\n# Not an anchor\n```\n\n# A guide\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closePackageFixture(t, root)
	for _, test := range []struct {
		body string
		good bool
	}{
		{"[guide](guide.md#a-guide) [duplicate](guide.md#a-guide-1)", true},
		{"[external](https://example.invalid/no-network-required)", true},
		{"[missing](absent.md)", false},
		{"[missing](guide.md#absent)", false},
		{"[fenced](guide.md#not-an-anchor)", false},
		{"[escape](../outside.md)", false},
		{"[query](guide.md?unmaintained=1)", false},
		{strings.Repeat("[guide](guide.md) ", 257), false},
		{"no inline links", false},
	} {
		if err := os.WriteFile(filepath.Join(dir, "REFACTORING.md"), []byte(test.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkPlanningLinks(root); (err == nil) != test.good {
			t.Fatalf("unexpected link validation for %q: %v", test.body[:min(80, len(test.body))], err)
		}
	}
}
