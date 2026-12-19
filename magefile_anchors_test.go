//go:build mage

// Copyright (C) 2026 Chris Boot
// Copyright (C) 2026 Vox Pupuli and contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

package main

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
	"unicode"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// markdownlint's MD051 checks a fragment link only within its own page. A
// link to a heading on another page is checked by nothing else, and the
// rename moved headings that other pages and the chart's own messages link
// to, so one left on an old anchor lands at the top of the page and says
// nothing. These specs resolve every such link against the page it names.

var (
	atxHeading = regexp.MustCompile(`^#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$`)
	htmlAnchor = regexp.MustCompile(`<a\s+(?:id|name)="([^"]+)"`)
	inlineLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	refLink    = regexp.MustCompile(`^\s*\[[^\]]+\]:\s*(\S+)`)
	mdLinkText = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	// The repository's own pages, linked absolutely: the chart's README is
	// read on Artifact Hub and its messages in a terminal, where a relative
	// link resolves to nothing.
	repoPageLink = regexp.MustCompile(`https://github\.com/voxpupuli/vx-cadno/blob/main/([^\s#)"'>]+\.md)#([A-Za-z0-9_-]+)`)
)

// githubSlug returns the anchor GitHub gives a heading: its rendered text,
// lowercased, keeping letters, digits, hyphens and underscores, with each
// space a hyphen.
func githubSlug(heading string) string {
	text := mdLinkText.ReplaceAllString(heading, "$1")
	text = strings.NewReplacer("`", "", "**", "", "*", "").Replace(text)
	var b strings.Builder
	for _, r := range strings.ToLower(text) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// markdownAnchors returns every fragment a page answers to: each heading's
// slug, numbered from -1 when it repeats, and each explicit <a id>.
func markdownAnchors(data []byte) map[string]bool {
	anchors := map[string]bool{}
	seen := map[string]int{}
	fenced := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if fenced {
			continue
		}
		for _, m := range htmlAnchor.FindAllStringSubmatch(line, -1) {
			anchors[m[1]] = true
		}
		if m := atxHeading.FindStringSubmatch(line); m != nil {
			slug := githubSlug(m[1])
			if n := seen[slug]; n > 0 {
				anchors[fmt.Sprintf("%s-%d", slug, n)] = true
			} else {
				anchors[slug] = true
			}
			seen[slug]++
		}
	}
	return anchors
}

// brokenAnchorLinks checks every link to a heading on another page: relative
// links from the Markdown pages among files, and absolute links to this
// repository's pages from any of them. It returns the ones that resolve to
// no anchor, and how many it checked.
func brokenAnchorLinks(files []string, read func(string) ([]byte, error)) (broken []string, checked int) {
	cache := map[string]map[string]bool{}
	anchorsOf := func(page string) (map[string]bool, bool) {
		if a, ok := cache[page]; ok {
			return a, a != nil
		}
		data, err := read(page)
		if err != nil {
			cache[page] = nil
			return nil, false
		}
		cache[page] = markdownAnchors(data)
		return cache[page], true
	}
	check := func(from string, line int, page, frag string) {
		checked++
		anchors, ok := anchorsOf(page)
		switch {
		case !ok:
			broken = append(broken, fmt.Sprintf("%s:%d: %s#%s: no such page", from, line, page, frag))
		case !anchors[frag]:
			broken = append(broken, fmt.Sprintf("%s:%d: %s#%s: no such heading or anchor", from, line, page, frag))
		}
	}
	for _, file := range files {
		data, err := read(file)
		if err != nil {
			continue // a tracked symlink to a directory, or a file deleted in the worktree
		}
		md := strings.HasSuffix(file, ".md")
		fenced := false
		for i, line := range strings.Split(string(data), "\n") {
			for _, m := range repoPageLink.FindAllStringSubmatch(line, -1) {
				check(file, i+1, m[1], m[2])
			}
			if !md {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
				continue
			}
			if fenced {
				continue
			}
			var targets []string
			for _, m := range inlineLink.FindAllStringSubmatch(line, -1) {
				targets = append(targets, m[1])
			}
			if m := refLink.FindStringSubmatch(line); m != nil {
				targets = append(targets, m[1])
			}
			for _, target := range targets {
				page, frag, ok := strings.Cut(target, "#")
				// Same-page fragments are MD051's; other schemes are not ours.
				if !ok || page == "" || strings.Contains(page, "://") || !strings.HasSuffix(page, ".md") {
					continue
				}
				check(file, i+1, path.Clean(path.Join(path.Dir(file), page)), frag)
			}
		}
	}
	return broken, checked
}

var _ = Describe("links to a heading on another page", func() {
	fixture := func(pages map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if s, ok := pages[p]; ok {
				return []byte(s), nil
			}
			return nil, os.ErrNotExist
		}
	}

	DescribeTable("slug a heading as GitHub does",
		func(heading, slug string) {
			Expect(githubSlug(heading)).To(Equal(slug))
		},
		Entry("an apostrophe", "vx-cadno's own serving certificate", "vx-cadnos-own-serving-certificate"),
		Entry("a code span", "Variables under `OPENVOX_CA_*`", "variables-under-openvox_ca_"),
		Entry("a link", "See [the guide](upgrading.md)", "see-the-guide"),
		Entry("punctuation", "Step 7: start vx-cadno", "step-7-start-vx-cadno"),
		Entry("a slash", "Packages: deb/rpm", "packages-debrpm"),
	)

	It("numbers a repeated heading from -1", func() {
		anchors := markdownAnchors([]byte("# Notes\n\n## Notes\n\n## Notes\n"))
		Expect(anchors).To(HaveKey("notes"))
		Expect(anchors).To(HaveKey("notes-1"))
		Expect(anchors).To(HaveKey("notes-2"))
	})

	It("does not take a comment in a fenced block for a heading", func() {
		Expect(markdownAnchors([]byte("```sh\n# not a heading\n```\n"))).To(BeEmpty())
	})

	It("finds a link to a heading that is not there", func() {
		read := fixture(map[string]string{
			"docs/a.md": "See [b](b.md#gone) and [b](b.md#here) and [c](../c.md#x).\n",
			"docs/b.md": "# Here\n",
			"c.md":      "<a id=\"x\"></a>\n",
			// Split so the tree-wide spec below does not read this line.
			"charts/x/R.md": "[u](https://github.com/voxpupuli/vx-cadno/blob/main/" + "docs/b.md#gone)\n",
		})
		broken, checked := brokenAnchorLinks([]string{"docs/a.md", "charts/x/R.md"}, read)
		Expect(checked).To(Equal(4))
		Expect(broken).To(ConsistOf(
			"docs/a.md:1: docs/b.md#gone: no such heading or anchor",
			"charts/x/R.md:1: docs/b.md#gone: no such heading or anchor",
		))
	})

	// The chart's messages are why absolute links are read outside Markdown,
	// and a docs example in a fence can carry one too; a relative link means
	// nothing in either place, so it is not checked there.
	It("checks absolute links outside Markdown and inside fences, and relative ones in neither", func() {
		read := fixture(map[string]string{
			"docs/b.md": "# Here\n",
			// Split so the tree-wide spec below does not read these lines.
			"charts/x/templates/_helpers.tpl": `{{- fail "see https://github.com/voxpupuli/vx-cadno/blob/main/` +
				`docs/b.md#gone" -}}` + "\n[r](docs/b.md#not-checked)\n",
			"docs/c.md": "```sh\n# https://github.com/voxpupuli/vx-cadno/blob/main/" +
				"docs/b.md#gone-too\n[r](b.md#not-checked)\n```\n",
		})
		broken, checked := brokenAnchorLinks([]string{"charts/x/templates/_helpers.tpl", "docs/c.md"}, read)
		Expect(broken).To(ConsistOf(
			"charts/x/templates/_helpers.tpl:1: docs/b.md#gone: no such heading or anchor",
			"docs/c.md:2: docs/b.md#gone-too: no such heading or anchor",
		))
		Expect(checked).To(Equal(2), "a relative link outside Markdown, or inside a fence, is not checked")
	})

	It("finds a link to a page that is not there", func() {
		broken, _ := brokenAnchorLinks([]string{"a.md"}, fixture(map[string]string{"a.md": "[x](gone.md#y)\n"}))
		Expect(broken).To(ConsistOf("a.md:1: gone.md#y: no such page"))
	})

	It("resolve to a heading or anchor on the page they name", func() {
		out, err := gitListFiles([]string{"ls-files"})
		Expect(err).NotTo(HaveOccurred())
		var files []string
		for _, p := range strings.Split(out, "\n") {
			if p != "" && !strings.HasPrefix(p, ".claude/") {
				files = append(files, p)
			}
		}
		broken, checked := brokenAnchorLinks(files, os.ReadFile)
		// A listing that came back short, or a pattern that stopped matching,
		// would pass this vacuously.
		Expect(checked).To(BeNumerically(">", 300))
		Expect(broken).To(BeEmpty(), "point each at a heading that exists, or add an <a id> for the old one")
	})
})
