package ui

import (
	"bytes"
	"html"
	"html/template"
	"net/url"
	"path"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

type markdownResult struct {
	HTML       template.HTML
	HasMermaid bool
}

// renderMarkdown converts Markdown source into safe HTML using GFM extensions
// (without WithUnsafe, so raw HTML tags and unsafe URL schemes are stripped by
// goldmark). Relative links rewrite against viewBase, relative images rewrite
// against rawBase, fenced code blocks use Chroma syntax highlighting, and
// fenced ```mermaid blocks render for Mermaid.js.
func renderMarkdown(src []byte, currentPath, viewBase, rawBase string) (markdownResult, error) {
	currentDir := path.Dir(currentPath)
	if currentDir == "." || currentPath == "" {
		currentDir = ""
	}

	var hasMermaid bool

	md := goldmark.New(
		goldmark.WithExtensions(
			extension.GFM,
			extension.Typographer,
		),
		goldmark.WithParserOptions(
			parser.WithAutoHeadingID(),
			parser.WithASTTransformers(
				util.Prioritized(&mdRelativeLinkTransformer{
					currentDir: currentDir,
					viewBase:   strings.TrimRight(viewBase, "/"),
					rawBase:    strings.TrimRight(rawBase, "/"),
				}, 100),
			),
		),
		goldmark.WithRendererOptions(
			renderer.WithNodeRenderers(
				util.Prioritized(&mdCodeFenceRenderer{
					hasMermaid: &hasMermaid,
				}, 100),
			),
		),
	)

	var buf bytes.Buffer
	if err := md.Convert(src, &buf); err != nil {
		return markdownResult{}, err
	}
	return markdownResult{
		HTML:       template.HTML(buf.String()),
		HasMermaid: hasMermaid,
	}, nil
}

type mdRelativeLinkTransformer struct {
	currentDir string
	viewBase   string
	rawBase    string
}

var mdExternalLinkRel = []byte("ugc nofollow noopener noreferrer")

func (t *mdRelativeLinkTransformer) Transform(node *ast.Document, _ text.Reader, _ parser.Context) {
	_ = ast.Walk(node, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch v := n.(type) {
		case *ast.Image:
			if rewritten, ok := t.rewriteDest(string(v.Destination), t.rawBase); ok {
				v.Destination = []byte(rewritten)
			}
		case *ast.Link:
			dest := string(v.Destination)
			if rewritten, ok := t.rewriteDest(dest, t.viewBase); ok {
				v.Destination = []byte(rewritten)
			} else if mdIsExternalDest(dest) {
				v.SetAttributeString("rel", mdExternalLinkRel)
			}
		case *ast.AutoLink:
			if v.AutoLinkType == ast.AutoLinkURL {
				v.SetAttributeString("rel", mdExternalLinkRel)
			}
		}
		return ast.WalkContinue, nil
	})
}

func mdIsExternalDest(dest string) bool {
	dest = strings.TrimSpace(dest)
	if dest == "" || strings.HasPrefix(dest, "#") {
		return false
	}
	if strings.HasPrefix(dest, "//") {
		return true
	}
	u, err := url.Parse(dest)
	if err != nil {
		return false
	}
	return u.Scheme != "" || u.Host != ""
}

func (t *mdRelativeLinkTransformer) rewriteDest(dest, base string) (string, bool) {
	dest = strings.TrimSpace(dest)
	if dest == "" || strings.HasPrefix(dest, "#") || base == "" {
		return "", false
	}
	u, err := url.Parse(dest)
	if err != nil {
		return "", false
	}
	if u.Scheme != "" || u.Host != "" || strings.HasPrefix(dest, "//") {
		return "", false
	}
	var resolved string
	if strings.HasPrefix(u.Path, "/") {
		resolved = strings.TrimPrefix(path.Clean(u.Path), "/")
	} else {
		resolved = strings.TrimPrefix(path.Clean("/"+path.Join(t.currentDir, u.Path)), "/")
	}
	out := base + "/" + escapePathSegments(resolved)
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		out += "#" + u.Fragment
	}
	return out, true
}

func escapePathSegments(p string) string {
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

type mdCodeFenceRenderer struct {
	hasMermaid *bool
}

func (r *mdCodeFenceRenderer) RegisterFuncs(reg renderer.NodeRendererFuncRegisterer) {
	reg.Register(ast.KindFencedCodeBlock, r.renderFencedCodeBlock)
}

func (r *mdCodeFenceRenderer) renderFencedCodeBlock(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	n := node.(*ast.FencedCodeBlock)
	lang := strings.ToLower(strings.TrimSpace(string(n.Language(source))))

	var codeBuf bytes.Buffer
	lines := n.Lines()
	for i := 0; i < lines.Len(); i++ {
		line := lines.At(i)
		codeBuf.Write(line.Value(source))
	}
	rawCode := codeBuf.String()

	if lang == "mermaid" {
		*r.hasMermaid = true
		_, _ = w.WriteString(`<div class="mermaid-block"><div class="mermaid">`)
		_, _ = w.WriteString(html.EscapeString(rawCode))
		_, _ = w.WriteString(`</div></div>` + "\n")
		return ast.WalkSkipChildren, nil
	}

	if lang != "" {
		if highlighted, ok := highlightInlineCode(lang, rawCode); ok {
			_, _ = w.WriteString(highlighted)
			return ast.WalkSkipChildren, nil
		}
	}

	_, _ = w.WriteString("<pre><code")
	if lang != "" {
		_, _ = w.WriteString(` class="language-` + html.EscapeString(lang) + `"`)
	}
	_, _ = w.WriteString(">")
	_, _ = w.WriteString(html.EscapeString(rawCode))
	_, _ = w.WriteString("</code></pre>\n")
	return ast.WalkSkipChildren, nil
}
