package rubygems

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxMetadataYAMLBytes = 4 << 20 // 4 MiB

// GemDependency represents one runtime dependency of a RubyGem version.
type GemDependency struct {
	Name         string `json:"name"`
	Requirements string `json:"requirements"` // e.g. ">= 1.0, < 2.0"
}

// GemMetadata holds parsed fields from metadata.gz inside a .gem tar archive.
type GemMetadata struct {
	Name             string
	Version          string
	Platform         string
	Summary          string
	Description      string
	Homepage         string
	Authors          []string
	Licenses         []string
	RequiredRuby     string
	RequiredRubyGems string
	Dependencies     []GemDependency
}

// ParseGemMetadata reads a .gem (uncompressed tar) stream, locates metadata.gz,
// gunzips it, and parses the gemspec YAML.
func ParseGemMetadata(r io.Reader) (*GemMetadata, error) {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("gem archive missing metadata.gz")
		}
		if err != nil {
			return nil, fmt.Errorf("read gem tar: %w", err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if name != "metadata.gz" {
			continue
		}
		gr, err := gzip.NewReader(io.LimitReader(tr, maxMetadataYAMLBytes))
		if err != nil {
			return nil, fmt.Errorf("open metadata.gz: %w", err)
		}
		raw, err := io.ReadAll(io.LimitReader(gr, maxMetadataYAMLBytes+1))
		_ = gr.Close()
		if err != nil {
			return nil, fmt.Errorf("read metadata.gz: %w", err)
		}
		if len(raw) > maxMetadataYAMLBytes {
			return nil, errors.New("metadata.gz exceeds size limit")
		}
		return ParseMetadataYAML(raw)
	}
}

// ParseMetadataYAML parses Ruby Psych-serialized Gem::Specification YAML.
func ParseMetadataYAML(raw []byte) (*GemMetadata, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse gemspec yaml: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, errors.New("empty gemspec yaml")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("gemspec yaml root must be a mapping")
	}

	meta := &GemMetadata{Platform: "ruby"}
	for i := 0; i+1 < len(root.Content); i += 2 {
		key := strings.TrimSpace(root.Content[i].Value)
		val := root.Content[i+1]
		switch key {
		case "name":
			meta.Name = strings.TrimSpace(nodeScalar(val))
		case "version":
			if s := strings.TrimSpace(extractGemVersion(val)); s != "" {
				meta.Version = s
			}
		case "platform":
			if s := strings.TrimSpace(nodeScalar(val)); s != "" {
				meta.Platform = s
			}
		case "summary":
			meta.Summary = strings.TrimSpace(nodeScalar(val))
		case "description":
			meta.Description = strings.TrimSpace(nodeScalar(val))
		case "homepage":
			meta.Homepage = strings.TrimSpace(nodeScalar(val))
		case "authors":
			meta.Authors = nodeStringList(val)
		case "licenses":
			meta.Licenses = nodeStringList(val)
		case "required_ruby_version":
			meta.RequiredRuby = extractGemRequirement(val)
		case "required_rubygems_version":
			meta.RequiredRubyGems = extractGemRequirement(val)
		case "dependencies":
			meta.Dependencies = extractGemDependencies(val)
		}
	}
	if meta.Name == "" || meta.Version == "" {
		return nil, errors.New("gemspec missing name or version")
	}
	if meta.Platform == "" {
		meta.Platform = "ruby"
	}
	if err := validateGemMetadata(meta); err != nil {
		return nil, err
	}
	return meta, nil
}

func hasControlOrDelims(s string, rejectComma, rejectSpace bool) bool {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '|' || c == ':' {
			return true
		}
		if rejectComma && c == ',' {
			return true
		}
		if rejectSpace && c == ' ' {
			return true
		}
	}
	return false
}

func validateRequirementExpr(req string) error {
	if req == "" {
		return nil
	}
	if hasControlOrDelims(req, false, false) {
		return fmt.Errorf("invalid requirement %q: contains forbidden characters", req)
	}
	for _, part := range strings.Split(req, ", ") {
		if strings.Contains(part, ",") {
			return fmt.Errorf("invalid requirement %q: unexpected comma delimiter", req)
		}
	}
	return nil
}

func validateGemMetadata(meta *GemMetadata) error {
	if hasControlOrDelims(meta.Version, true, true) {
		return fmt.Errorf("invalid gem version %q", meta.Version)
	}
	if hasControlOrDelims(meta.Platform, true, true) {
		return fmt.Errorf("invalid gem platform %q", meta.Platform)
	}
	if err := validateRequirementExpr(meta.RequiredRuby); err != nil {
		return fmt.Errorf("invalid required_ruby_version: %w", err)
	}
	if err := validateRequirementExpr(meta.RequiredRubyGems); err != nil {
		return fmt.Errorf("invalid required_rubygems_version: %w", err)
	}
	for _, dep := range meta.Dependencies {
		if hasControlOrDelims(dep.Name, true, true) {
			return fmt.Errorf("invalid dependency name %q", dep.Name)
		}
		if err := validateRequirementExpr(dep.Requirements); err != nil {
			return fmt.Errorf("invalid dependency %q requirement: %w", dep.Name, err)
		}
	}
	return nil
}

func nodeScalar(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return ""
}

func nodeStringList(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind == yaml.ScalarNode && strings.TrimSpace(n.Value) != "" {
		return []string{strings.TrimSpace(n.Value)}
	}
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []string
	for _, item := range n.Content {
		if s := strings.TrimSpace(nodeScalar(item)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func mappingGet(n *yaml.Node, key string) *yaml.Node {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func extractGemVersion(n *yaml.Node) string {
	if s := nodeScalar(n); s != "" {
		return s
	}
	if v := mappingGet(n, "version"); v != nil {
		return nodeScalar(v)
	}
	return ""
}

func extractGemRequirement(n *yaml.Node) string {
	if s := nodeScalar(n); s != "" {
		return strings.TrimSpace(s)
	}
	reqsNode := mappingGet(n, "requirements")
	if reqsNode == nil || reqsNode.Kind != yaml.SequenceNode {
		return ""
	}
	var parts []string
	for _, pair := range reqsNode.Content {
		if pair.Kind == yaml.AliasNode && pair.Alias != nil {
			pair = pair.Alias
		}
		if pair.Kind == yaml.SequenceNode && len(pair.Content) >= 2 {
			op := strings.TrimSpace(nodeScalar(pair.Content[0]))
			ver := strings.TrimSpace(extractGemVersion(pair.Content[1]))
			if op != "" && ver != "" {
				parts = append(parts, op+" "+ver)
			}
		} else if s := strings.TrimSpace(nodeScalar(pair)); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

func extractGemDependencies(n *yaml.Node) []GemDependency {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	if n.Kind != yaml.SequenceNode {
		return nil
	}
	var deps []GemDependency
	for _, item := range n.Content {
		if item.Kind == yaml.AliasNode && item.Alias != nil {
			item = item.Alias
		}
		if item.Kind != yaml.MappingNode {
			continue
		}
		depType := strings.TrimPrefix(strings.TrimSpace(nodeScalar(mappingGet(item, "type"))), ":")
		if depType != "" && depType != "runtime" {
			continue
		}
		name := strings.TrimSpace(nodeScalar(mappingGet(item, "name")))
		if name == "" {
			continue
		}
		req := extractGemRequirement(mappingGet(item, "requirement"))
		if req == "" {
			req = extractGemRequirement(mappingGet(item, "version_requirements"))
		}
		if req == "" {
			req = ">= 0"
		}
		deps = append(deps, GemDependency{
			Name:         name,
			Requirements: req,
		})
	}
	return deps
}

var gemVersionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.]*$`)

var knownPlatformPrefixes = map[string]bool{
	"ruby": true, "java": true, "jruby": true, "dalvik": true, "dotnet": true,
	"x86": true, "x64": true, "x86_64": true, "amd64": true,
	"i386": true, "i486": true, "i586": true, "i686": true,
	"arm": true, "arm64": true, "aarch64": true, "armv7l": true, "armv6l": true,
	"universal": true, "powerpc": true, "powerpc64le": true, "ppc64le": true,
	"s390x": true, "sparc": true, "riscv64": true, "mips": true,
	"mswin32": true, "mswin64": true, "mingw32": true, "mingw": true,
	"linux": true, "darwin": true, "freebsd": true, "openbsd": true, "netbsd": true, "solaris": true,
}

func isPlatformToken(tok string) bool {
	lower := strings.ToLower(tok)
	if knownPlatformPrefixes[lower] {
		return true
	}
	for _, pfx := range []string{"arm64", "aarch64", "x86_64", "x86", "x64", "universal", "mswin", "mingw", "darwin", "linux", "java"} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return false
}

// ParseGemFilename splits "<name>-<version>[-<platform>].gem" into its
// components. For pure-Ruby gems, platform is returned as "ruby".
func ParseGemFilename(filename string) (name, version, platform string, ok bool) {
	stem, hasExt := strings.CutSuffix(filename, ".gem")
	if !hasExt || stem == "" || strings.Contains(stem, "/") {
		return "", "", "", false
	}
	parts := strings.Split(stem, "-")
	if len(parts) < 2 {
		return "", "", "", false
	}

	// First check for platform-suffixed gems (<name>-<ver>-<platform...>).
	for i := len(parts) - 2; i >= 1; i-- {
		if gemVersionRE.MatchString(parts[i]) && isPlatformToken(parts[i+1]) {
			return strings.Join(parts[:i], "-"), parts[i], strings.Join(parts[i+1:], "-"), true
		}
	}
	// Standard pure-Ruby gem (<name>-<ver>.gem).
	last := parts[len(parts)-1]
	if gemVersionRE.MatchString(last) {
		return strings.Join(parts[:len(parts)-1], "-"), last, "ruby", true
	}
	return "", "", "", false
}

// IsPrerelease reports whether a RubyGems version contains any ASCII letter
// (RubyGems convention, e.g. "1.0.0.pre.1", "2.0.0.rc1", "1.0.0.alpha").
func IsPrerelease(version string) bool {
	for i := range len(version) {
		c := version[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// FullVersion returns "<version>" for pure-Ruby gems or "<version>-<platform>".
func FullVersion(version, platform string) string {
	if platform == "" || platform == "ruby" {
		return version
	}
	return version + "-" + platform
}

// SpecTuple is one entry in RubyGems Marshal 4.8 specs indexes.
type SpecTuple struct {
	Name     string
	Version  string
	Platform string
}

// EncodeSpecs48Gz encodes a slice of SpecTuples in Ruby Marshal 4.8 format,
// gzip-compressed, compatible with RubyGems' specs.4.8.gz / latest_specs.4.8.gz.
func EncodeSpecs48Gz(specs []SpecTuple) ([]byte, error) {
	var raw bytes.Buffer
	m := &marshalWriter{buf: &raw, syms: make(map[string]int)}
	raw.Write([]byte{0x04, 0x08}) // Marshal version 4.8
	raw.WriteByte('[')
	m.writeFixnum(len(specs))
	for _, sp := range specs {
		plat := sp.Platform
		if plat == "" {
			plat = "ruby"
		}
		raw.WriteByte('[')
		m.writeFixnum(3)
		m.writeUTF8String(sp.Name)
		// Gem::Version via TYPE_USRMARSHAL ('U') -> :Gem::Version, [ver]
		raw.WriteByte('U')
		m.writeSymbol("Gem::Version")
		raw.WriteByte('[')
		m.writeFixnum(1)
		m.writeUTF8String(sp.Version)
		m.writeUTF8String(plat)
	}

	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	if _, err := gw.Write(raw.Bytes()); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return gz.Bytes(), nil
}

type marshalWriter struct {
	buf  *bytes.Buffer
	syms map[string]int
}

func (m *marshalWriter) writeFixnum(n int) {
	switch {
	case n == 0:
		m.buf.WriteByte(0)
	case n > 0 && n <= 122:
		m.buf.WriteByte(byte(n + 5))
	case n > 0 && n <= 0xff:
		m.buf.Write([]byte{1, byte(n)})
	case n > 0 && n <= 0xffff:
		m.buf.Write([]byte{2, byte(n), byte(n >> 8)})
	case n > 0 && n <= 0xffffff:
		m.buf.Write([]byte{3, byte(n), byte(n >> 8), byte(n >> 16)})
	default:
		m.buf.Write([]byte{4, byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)})
	}
}

func (m *marshalWriter) writeSymbol(s string) {
	if idx, ok := m.syms[s]; ok {
		m.buf.WriteByte(';')
		m.writeFixnum(idx)
		return
	}
	m.syms[s] = len(m.syms)
	m.buf.WriteByte(':')
	m.writeFixnum(len(s))
	m.buf.WriteString(s)
}

func (m *marshalWriter) writeUTF8String(s string) {
	m.buf.WriteByte('I')
	m.buf.WriteByte('"')
	m.writeFixnum(len(s))
	m.buf.WriteString(s)
	m.writeFixnum(1)
	m.writeSymbol("E")
	m.buf.WriteByte('T')
}
