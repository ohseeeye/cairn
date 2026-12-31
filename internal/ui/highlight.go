package ui

import (
	"bytes"
	"html"
	"html/template"
	"path"
	"strings"
	"sync"

	"github.com/alecthomas/chroma/v2"
	chromahtml "github.com/alecthomas/chroma/v2/formatters/html"
	"github.com/alecthomas/chroma/v2/lexers"
	"github.com/alecthomas/chroma/v2/styles"
)

const maxHighlightBytes = 512 << 10 // 512 KiB cap for server-side syntax highlighting

var (
	chromaCSSOnce sync.Once
	chromaCSSVal  template.CSS
)

// chromaThemeCSS returns light + dark Chroma CSS classes (generated once),
// honoring both explicit <html data-theme="light|dark"> overrides and system
// prefers-color-scheme when no override is set.
func chromaThemeCSS() template.CSS {
	chromaCSSOnce.Do(func() {
		f := chromahtml.New(chromahtml.WithClasses(true))
		var lightBuf, darkBuf bytes.Buffer
		lightStyle := styles.Get("github")
		darkStyle := styles.Get("github-dark")
		_ = f.WriteCSS(&lightBuf, lightStyle)
		_ = f.WriteCSS(&darkBuf, darkStyle)
		darkCSS := darkBuf.String()

		var out strings.Builder
		out.WriteString(lightBuf.String())
		out.WriteString("\n")
		out.WriteString(scopeCSSLines(darkCSS, `:root[data-theme="dark"]`))
		out.WriteString("\n@media (prefers-color-scheme: dark) {\n")
		out.WriteString(scopeCSSLines(darkCSS, `:root:not([data-theme="light"])`))
		out.WriteString("\n}\n")
		chromaCSSVal = template.CSS(out.String())
	})
	return chromaCSSVal
}

func scopeCSSLines(css, prefix string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(css, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		if idx := strings.IndexByte(trimmed, '{'); idx > 0 {
			selectors := strings.Split(trimmed[:idx], ",")
			for i, sel := range selectors {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(prefix)
				b.WriteByte(' ')
				b.WriteString(strings.TrimSpace(sel))
			}
			b.WriteByte(' ')
			b.WriteString(trimmed[idx:])
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// highlightFile renders source code for filename with syntax highlighting and
// linkable line numbers (#L1, #L2, ...). Large files fall back to plain escaped
// text with line numbers.
func highlightFile(filename string, src []byte) (rendered template.HTML, lineCount int, langName string) {
	text := string(src)
	lineCount = strings.Count(text, "\n")
	if len(text) > 0 && !strings.HasSuffix(text, "\n") {
		lineCount++
	}

	if len(src) > maxHighlightBytes {
		return renderPlainCodeTable(text), lineCount, "Plain text"
	}

	lexer := lexers.Match(filename)
	if lexer == nil {
		lexer = lexers.Analyse(text)
	}
	if lexer == nil {
		lexer = lexers.Fallback
	}
	lexer = chroma.Coalesce(lexer)
	langName = lexer.Config().Name

	iter, err := lexer.Tokenise(nil, text)
	if err != nil {
		return renderPlainCodeTable(text), lineCount, "Plain text"
	}
	formatter := chromahtml.New(
		chromahtml.WithClasses(true),
		chromahtml.WithLineNumbers(true),
		chromahtml.LineNumbersInTable(true),
		chromahtml.WithLinkableLineNumbers(true, "L"),
		chromahtml.TabWidth(4),
	)
	var buf bytes.Buffer
	if err := formatter.Format(&buf, styles.Get("github"), iter); err != nil {
		return renderPlainCodeTable(text), lineCount, "Plain text"
	}
	return template.HTML(buf.String()), lineCount, langName
}

// highlightInlineCode highlights a Markdown fenced code block without line numbers.
func highlightInlineCode(lang, code string) (string, bool) {
	if len(code) > maxHighlightBytes {
		return "", false
	}
	lexer := lexers.Get(lang)
	if lexer == nil {
		return "", false
	}
	lexer = chroma.Coalesce(lexer)
	iter, err := lexer.Tokenise(nil, code)
	if err != nil {
		return "", false
	}
	formatter := chromahtml.New(
		chromahtml.WithClasses(true),
		chromahtml.TabWidth(4),
	)
	var buf bytes.Buffer
	if err := formatter.Format(&buf, styles.Get("github"), iter); err != nil {
		return "", false
	}
	return buf.String(), true
}

func renderPlainCodeTable(text string) template.HTML {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	var b strings.Builder
	b.WriteString(`<table class="code-table"><tbody>`)
	for i, line := range lines {
		n := itoa(i + 1)
		b.WriteString(`<tr id="L`)
		b.WriteString(n)
		b.WriteString(`"><td class="ln"><a href="#L`)
		b.WriteString(n)
		b.WriteString(`">`)
		b.WriteString(n)
		b.WriteString(`</a></td><td class="lc">`)
		b.WriteString(html.EscapeString(line))
		b.WriteString(`</td></tr>`)
	}
	b.WriteString(`</tbody></table>`)
	return template.HTML(b.String())
}

func isBinaryContent(data []byte) bool {
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	return bytes.IndexByte(sample, 0) >= 0
}

func isMarkdownFilename(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".md", ".markdown", ".mdown", ".mkd":
		return true
	default:
		return false
	}
}

func isImageFilename(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif":
		return true
	default:
		return false
	}
}
