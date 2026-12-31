// Package ci implements Cairn's Compose-native CI runner (cairn.compose.yaml).
//
// Pipelines are written in standard Docker/Podman Compose format so jobs remain
// locally runnable with `docker compose -f cairn.compose.yaml run --rm <job>`.
// Cairn-specific orchestration metadata (triggers, auto-SemVer versioning,
// publishing targets, ephemeral tokens, cache toggles) lives exclusively under
// Compose's official `x-cairn` extension field so nothing leaks into container
// or image labels.
package ci

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ohseeeye/cairn/internal/storage"
	"gopkg.in/yaml.v3"
)

// ComposeFileNames lists the repository paths searched in order for a CI
// pipeline definition.
var ComposeFileNames = []string{
	"cairn.compose.yaml",
	".cairn/compose.yaml",
	"compose.ci.yaml",
}

// ComposeFile is the parsed representation of a Cairn CI compose specification.
type ComposeFile struct {
	XCairn   XCairnTop                 `yaml:"x-cairn"`
	Services map[string]ComposeService `yaml:"services"`
}

// XCairnTop holds repository-wide CI settings from the top-level `x-cairn` block.
type XCairnTop struct {
	Versioning    VersioningConfig `yaml:"versioning"`
	On            StringList       `yaml:"on"`
	Timeout       string           `yaml:"timeout"`
	UseCache      *bool            `yaml:"use_cache"`
	DefaultBranch string           `yaml:"default_branch"`
}

// VersioningConfig controls whether Cairn relies on manual Git tags ("tag",
// the default) or automatically bumps SemVer tags on default-branch pushes
// based on commit messages ("auto").
type VersioningConfig struct {
	Mode   string `yaml:"mode"`   // "tag" (default) or "auto"
	Branch string `yaml:"branch"` // branch eligible for auto-tagging (defaults to repo default branch)
	Prefix string `yaml:"prefix"` // tag prefix (default "v")
}

// UnmarshalYAML allows `versioning: auto` / `versioning: tag` shorthand as well
// as the full mapping form `{mode: auto, branch: main, prefix: "v"}`.
func (v *VersioningConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var mode string
		if err := value.Decode(&mode); err != nil {
			return err
		}
		v.Mode = strings.TrimSpace(mode)
		return nil
	}
	type rawVersioning VersioningConfig
	var raw rawVersioning
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*v = VersioningConfig(raw)
	return nil
}

// EffectiveMode returns "auto" or "tag".
func (v VersioningConfig) EffectiveMode() string {
	m := strings.ToLower(strings.TrimSpace(v.Mode))
	if m == "" {
		return "tag"
	}
	return m
}

// EffectivePrefix returns the configured tag prefix, defaulting to "v".
func (v VersioningConfig) EffectivePrefix() string {
	if v.Prefix == "" {
		return "v"
	}
	return v.Prefix
}

// ComposeService represents one Compose service definition (either a CI job or
// a sidecar container like Postgres/Redis).
type ComposeService struct {
	Image       string           `yaml:"image"`
	Build       *BuildSpec       `yaml:"build"`
	Command     CommandSpec      `yaml:"command"`
	Entrypoint  CommandSpec      `yaml:"entrypoint"`
	WorkingDir  string           `yaml:"working_dir"`
	Environment EnvSpec          `yaml:"environment"`
	Volumes     []VolumeSpec     `yaml:"volumes"`
	DependsOn   DependsOnSpec    `yaml:"depends_on"`
	Healthcheck *HealthcheckSpec `yaml:"healthcheck"`
	XCairn      XCairnService    `yaml:"x-cairn"`
	// Security-sensitive fields inspected and rejected by validation:
	Privileged  bool              `yaml:"privileged"`
	CapAdd      []string          `yaml:"cap_add"`
	NetworkMode string            `yaml:"network_mode"`
	Pid         string            `yaml:"pid"`
	Ipc         string            `yaml:"ipc"`
	Devices     []string          `yaml:"devices"`
	SecurityOpt []string          `yaml:"security_opt"`
	Ports       []any             `yaml:"ports"`
	ExtraHosts  []string          `yaml:"extra_hosts"`
	User        string            `yaml:"user"`
	Labels      map[string]string `yaml:"labels"`
}

// XCairnService holds per-service CI orchestration metadata.
type XCairnService struct {
	On        StringList     `yaml:"on"`
	Service   bool           `yaml:"service"`   // explicit sidecar marker
	Publish   *PublishConfig `yaml:"publish"`   // declarative publish target (OCI or package ecosystem)
	Artifacts StringList     `yaml:"artifacts"` // workspace paths to collect for package publishing
	Token     string         `yaml:"token"`     // "" or "push" (ephemeral scoped token escape hatch)
	UseCache  *bool          `yaml:"use_cache"` // opt out of Cairn automatic proxy/BuildKit caching
	Timeout   string         `yaml:"timeout"`   // per-job timeout override
}

// PublishConfig describes a declarative publish target handled by Cairn outside
// the untrusted build container.
type PublishConfig struct {
	Type       string   `yaml:"type"`        // oci, generic, npm, pypi, nuget, rubygems, apt, composer, go
	Repo       string   `yaml:"repo"`        // OCI image repo (defaults to git repo name)
	Package    string   `yaml:"package"`     // generic package name override (defaults to git repo name)
	Dist       string   `yaml:"dist"`        // APT distribution codename (e.g. "bookworm")
	Component  string   `yaml:"component"`   // APT component (e.g. "main")
	Platforms  []string `yaml:"platforms"`   // optional multi-arch platforms for buildx
	Tags       []string `yaml:"tags"`        // explicit OCI tag templates
	SemverTags bool     `yaml:"semver_tags"` // also publish vX.Y and vX moving tags on stable SemVer
}

// UnmarshalYAML accepts shorthand strings like:
//   - "oci:ohseeeye/cairn" or "oci"
//   - "generic" or "generic:ohseeeye/cairn"
//   - "apt:bookworm/main"
//   - "pypi", "npm", "nuget", "rubygems", "composer", "go"
//
// as well as full YAML mappings.
func (p *PublishConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		kind, arg, hasArg := strings.Cut(s, ":")
		p.Type = strings.ToLower(strings.TrimSpace(kind))
		arg = strings.TrimSpace(arg)
		if hasArg && arg != "" {
			switch p.Type {
			case "oci":
				p.Repo = arg
			case "generic":
				p.Package = arg
			case "apt":
				dist, comp, ok := strings.Cut(arg, "/")
				p.Dist = strings.TrimSpace(dist)
				if ok {
					p.Component = strings.TrimSpace(comp)
				}
			default:
				p.Package = arg
			}
		}
		return nil
	}
	type rawPublish PublishConfig
	var raw rawPublish
	if err := value.Decode(&raw); err != nil {
		return err
	}
	raw.Type = strings.ToLower(strings.TrimSpace(raw.Type))
	*p = PublishConfig(raw)
	return nil
}

// BuildSpec parses Compose `build:` as either a string context path or mapping.
type BuildSpec struct {
	Context    string            `yaml:"context"`
	Dockerfile string            `yaml:"dockerfile"`
	Target     string            `yaml:"target"`
	Args       map[string]string `yaml:"args"`
}

func (b *BuildSpec) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var ctx string
		if err := value.Decode(&ctx); err != nil {
			return err
		}
		b.Context = strings.TrimSpace(ctx)
		return nil
	}
	type rawBuild struct {
		Context    string  `yaml:"context"`
		Dockerfile string  `yaml:"dockerfile"`
		Target     string  `yaml:"target"`
		Args       EnvSpec `yaml:"args"`
	}
	var raw rawBuild
	if err := value.Decode(&raw); err != nil {
		return err
	}
	b.Context = strings.TrimSpace(raw.Context)
	b.Dockerfile = strings.TrimSpace(raw.Dockerfile)
	b.Target = strings.TrimSpace(raw.Target)
	b.Args = raw.Args
	return nil
}

// CommandSpec parses Compose `command` / `entrypoint` as either a shell string
// or an argv list.
type CommandSpec struct {
	Shell string
	Args  []string
}

func (c *CommandSpec) IsSet() bool {
	return c.Shell != "" || len(c.Args) > 0
}

func (c *CommandSpec) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		c.Shell = s
		return nil
	}
	var args []string
	if err := value.Decode(&args); err != nil {
		return err
	}
	c.Args = args
	return nil
}

// EnvSpec parses Compose `environment` / `build.args` as either a mapping or a
// list of `KEY=VAL` entries.
type EnvSpec map[string]string

func (e *EnvSpec) UnmarshalYAML(value *yaml.Node) error {
	out := make(map[string]string)
	switch value.Kind {
	case yaml.MappingNode:
		var m map[string]any
		if err := value.Decode(&m); err != nil {
			return err
		}
		for k, v := range m {
			if v == nil {
				out[k] = ""
			} else {
				out[k] = fmt.Sprint(v)
			}
		}
	case yaml.SequenceNode:
		var list []string
		if err := value.Decode(&list); err != nil {
			return err
		}
		for _, item := range list {
			k, v, ok := strings.Cut(item, "=")
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			if ok {
				out[k] = v
			} else {
				out[k] = ""
			}
		}
	default:
		return fmt.Errorf("environment must be a map or list")
	}
	*e = out
	return nil
}

// VolumeSpec parses Compose short (`src:dst[:ro]`) and long volume mounts.
type VolumeSpec struct {
	Type     string `yaml:"type"`
	Source   string `yaml:"source"`
	Target   string `yaml:"target"`
	ReadOnly bool   `yaml:"read_only"`
}

func (v *VolumeSpec) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var raw string
		if err := value.Decode(&raw); err != nil {
			return err
		}
		parts := strings.Split(raw, ":")
		if len(parts) < 2 || len(parts) > 3 {
			return fmt.Errorf("invalid volume specification %q", raw)
		}
		v.Source = parts[0]
		v.Target = parts[1]
		if len(parts) == 3 {
			for opt := range strings.SplitSeq(parts[2], ",") {
				if strings.TrimSpace(opt) == "ro" {
					v.ReadOnly = true
				}
			}
		}
		if strings.HasPrefix(v.Source, ".") || strings.HasPrefix(v.Source, "/") || strings.Contains(v.Source, "/") {
			v.Type = "bind"
		} else {
			v.Type = "volume"
		}
		return nil
	}
	type rawVol VolumeSpec
	var raw rawVol
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*v = VolumeSpec(raw)
	if v.Type == "" {
		v.Type = "bind"
	}
	return nil
}

// DependsOnEntry describes one service dependency and its Compose condition.
type DependsOnEntry struct {
	Condition string `yaml:"condition"`
}

// DependsOnSpec parses Compose `depends_on` as either a list of service names
// or a map of service name → `{condition: ...}`.
type DependsOnSpec map[string]DependsOnEntry

func (d *DependsOnSpec) UnmarshalYAML(value *yaml.Node) error {
	out := make(map[string]DependsOnEntry)
	switch value.Kind {
	case yaml.SequenceNode:
		var names []string
		if err := value.Decode(&names); err != nil {
			return err
		}
		for _, name := range names {
			name = strings.TrimSpace(name)
			if name != "" {
				out[name] = DependsOnEntry{Condition: "service_started"}
			}
		}
	case yaml.MappingNode:
		var m map[string]DependsOnEntry
		if err := value.Decode(&m); err != nil {
			return err
		}
		for k, entry := range m {
			if entry.Condition == "" {
				entry.Condition = "service_started"
			}
			out[k] = entry
		}
	default:
		return fmt.Errorf("depends_on must be a list or map")
	}
	*d = out
	return nil
}

// HealthcheckSpec mirrors Compose `healthcheck:`.
type HealthcheckSpec struct {
	Test        StringList `yaml:"test"`
	Interval    string     `yaml:"interval"`
	Timeout     string     `yaml:"timeout"`
	Retries     int        `yaml:"retries"`
	StartPeriod string     `yaml:"start_period"`
	Disable     bool       `yaml:"disable"`
}

// StringList parses a YAML scalar or sequence of strings.
type StringList []string

func (s *StringList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		var single string
		if err := value.Decode(&single); err != nil {
			return err
		}
		if strings.TrimSpace(single) != "" {
			*s = []string{single}
		}
		return nil
	}
	var list []string
	if err := value.Decode(&list); err != nil {
		return err
	}
	*s = list
	return nil
}

var supportedPublishTypes = map[string]bool{
	"oci":      true,
	"generic":  true,
	"npm":      true,
	"pypi":     true,
	"nuget":    true,
	"rubygems": true,
	"apt":      true,
	"composer": true,
	"go":       true,
}

// ParseCompose parses and strictly validates a Cairn CI Compose file.
func ParseCompose(raw []byte) (*ComposeFile, error) {
	var cf ComposeFile
	if err := yaml.Unmarshal(raw, &cf); err != nil {
		return nil, fmt.Errorf("parse compose yaml: %w", err)
	}
	if err := cf.Validate(); err != nil {
		return nil, err
	}
	return &cf, nil
}

// Validate enforces structural correctness and strict container sandboxing rules.
func (cf *ComposeFile) Validate() error {
	if len(cf.Services) == 0 {
		return errors.New("compose file must define at least one service")
	}
	mode := cf.XCairn.Versioning.EffectiveMode()
	if mode != "tag" && mode != "auto" {
		return fmt.Errorf("x-cairn.versioning.mode %q must be \"tag\" or \"auto\"", cf.XCairn.Versioning.Mode)
	}
	if cf.XCairn.Timeout != "" {
		if d, err := time.ParseDuration(cf.XCairn.Timeout); err != nil || d <= 0 {
			return fmt.Errorf("invalid x-cairn.timeout %q", cf.XCairn.Timeout)
		}
	}

	names := make([]string, 0, len(cf.Services))
	for name := range cf.Services {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		svc := cf.Services[name]
		if !isValidServiceName(name) {
			return fmt.Errorf("invalid service name %q", name)
		}
		if svc.Image == "" && svc.Build == nil {
			return fmt.Errorf("service %q must specify image or build", name)
		}
		// Reject dangerous container privilege/host escape options.
		if svc.Privileged {
			return fmt.Errorf("service %q: privileged containers are not permitted in CI", name)
		}
		if len(svc.CapAdd) > 0 {
			return fmt.Errorf("service %q: cap_add is not permitted in CI", name)
		}
		if nm := strings.ToLower(strings.TrimSpace(svc.NetworkMode)); nm != "" && nm != "bridge" {
			return fmt.Errorf("service %q: network_mode %q is not permitted in CI", name, svc.NetworkMode)
		}
		if pid := strings.ToLower(strings.TrimSpace(svc.Pid)); pid != "" {
			return fmt.Errorf("service %q: pid %q is not permitted in CI", name, svc.Pid)
		}
		if ipc := strings.ToLower(strings.TrimSpace(svc.Ipc)); ipc != "" {
			return fmt.Errorf("service %q: ipc %q is not permitted in CI", name, svc.Ipc)
		}
		if len(svc.Devices) > 0 {
			return fmt.Errorf("service %q: host devices are not permitted in CI", name)
		}
		for _, opt := range svc.SecurityOpt {
			low := strings.ToLower(strings.TrimSpace(opt))
			if strings.Contains(low, "unconfined") {
				return fmt.Errorf("service %q: security_opt %q is not permitted in CI", name, opt)
			}
		}

		// Validate build paths stay within workspace.
		if svc.Build != nil {
			ctxPath := svc.Build.Context
			if ctxPath == "" {
				ctxPath = "."
			}
			if err := validateRelWorkspacePath(ctxPath); err != nil {
				return fmt.Errorf("service %q build.context: %w", name, err)
			}
			if svc.Build.Dockerfile != "" {
				if err := validateRelWorkspacePath(svc.Build.Dockerfile); err != nil {
					return fmt.Errorf("service %q build.dockerfile: %w", name, err)
				}
			}
		}

		// Validate volume mounts: bind mounts must stay inside workspace `.`.
		for _, vol := range svc.Volumes {
			if vol.Target == "" || !strings.HasPrefix(vol.Target, "/") {
				return fmt.Errorf("service %q: volume target %q must be an absolute container path", name, vol.Target)
			}
			if vol.Type == "bind" || strings.HasPrefix(vol.Source, "/") || strings.HasPrefix(vol.Source, ".") || strings.Contains(vol.Source, "/") {
				if err := validateRelWorkspacePath(vol.Source); err != nil {
					return fmt.Errorf("service %q volume %q: %w", name, vol.Source, err)
				}
			} else if vol.Source == "" || strings.Contains(vol.Source, "..") {
				return fmt.Errorf("service %q: invalid named volume %q", name, vol.Source)
			}
		}

		// Validate x-cairn service fields.
		if tok := strings.ToLower(strings.TrimSpace(svc.XCairn.Token)); tok != "" && tok != "push" {
			return fmt.Errorf("service %q: x-cairn.token %q must be \"push\" or empty", name, svc.XCairn.Token)
		}
		if svc.XCairn.Timeout != "" {
			if d, err := time.ParseDuration(svc.XCairn.Timeout); err != nil || d <= 0 {
				return fmt.Errorf("service %q: invalid x-cairn.timeout %q", name, svc.XCairn.Timeout)
			}
		}
		for _, art := range svc.XCairn.Artifacts {
			if err := validateRelWorkspacePath(art); err != nil {
				return fmt.Errorf("service %q x-cairn.artifacts %q: %w", name, art, err)
			}
		}
		if svc.XCairn.Publish != nil {
			pub := svc.XCairn.Publish
			if !supportedPublishTypes[pub.Type] {
				return fmt.Errorf("service %q: unsupported x-cairn.publish type %q", name, pub.Type)
			}
			if pub.Type == "oci" && svc.Build == nil {
				return fmt.Errorf("service %q: x-cairn.publish oci requires a build: section", name)
			}
			if pub.Type != "oci" && len(svc.XCairn.Artifacts) == 0 {
				return fmt.Errorf("service %q: x-cairn.publish %q requires x-cairn.artifacts", name, pub.Type)
			}
			if pub.Type == "apt" && (pub.Dist == "" || pub.Component == "") {
				return fmt.Errorf("service %q: x-cairn.publish apt requires dist and component (e.g. apt:bookworm/main)", name)
			}
		}

		// Validate depends_on targets exist.
		for dep, entry := range svc.DependsOn {
			if dep == name {
				return fmt.Errorf("service %q cannot depend on itself", name)
			}
			if _, ok := cf.Services[dep]; !ok {
				return fmt.Errorf("service %q depends_on unknown service %q", name, dep)
			}
			switch entry.Condition {
			case "", "service_started", "service_healthy", "service_completed_successfully":
			default:
				return fmt.Errorf("service %q depends_on %q: unsupported condition %q", name, dep, entry.Condition)
			}
		}
	}

	// Cycle check across all services.
	if err := cf.checkAcyclic(); err != nil {
		return err
	}
	return nil
}

func (cf *ComposeFile) checkAcyclic() error {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(cf.Services))
	var visit func(name string) error
	visit = func(name string) error {
		switch state[name] {
		case visiting:
			return fmt.Errorf("cyclic depends_on detected involving service %q", name)
		case visited:
			return nil
		}
		state[name] = visiting
		svc := cf.Services[name]
		deps := make([]string, 0, len(svc.DependsOn))
		for dep := range svc.DependsOn {
			deps = append(deps, dep)
		}
		slices.Sort(deps)
		for _, dep := range deps {
			if err := visit(dep); err != nil {
				return err
			}
		}
		state[name] = visited
		return nil
	}
	names := make([]string, 0, len(cf.Services))
	for name := range cf.Services {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if err := visit(name); err != nil {
			return err
		}
	}
	return nil
}

func isValidServiceName(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func validateRelWorkspacePath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return errors.New("path must not be empty")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || filepath.IsAbs(p) {
		return fmt.Errorf("absolute host path %q is not permitted", p)
	}
	cleaned := path.Clean(strings.ReplaceAll(p, "\\", "/"))
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("path %q escapes workspace root", p)
	}
	return nil
}

// EffectiveUseCache resolves whether Cairn automatic caching is enabled for svc.
func (cf *ComposeFile) EffectiveUseCache(svc ComposeService) bool {
	if svc.XCairn.UseCache != nil {
		return *svc.XCairn.UseCache
	}
	if cf.XCairn.UseCache != nil {
		return *cf.XCairn.UseCache
	}
	return true
}

// ExecutionPlan holds the resolved sidecars and topologically ordered job
// stages for a specific trigger event.
type ExecutionPlan struct {
	Sidecars         []string   // long-running helper services (e.g. postgres, redis)
	PreReleaseLevels [][]string // non-publish jobs grouped by parallel DAG level
	PublishLevels    [][]string // publish / push-token jobs run after pre-release + auto-tag
	AllJobs          []string   // deterministic ordered list of all non-sidecar jobs
}

// IsPublishJob reports whether a service publishes artifacts/images or requests
// an ephemeral push token.
func IsPublishJob(svc ComposeService) bool {
	return svc.XCairn.Publish != nil || strings.EqualFold(strings.TrimSpace(svc.XCairn.Token), "push")
}

// IsSidecar reports whether service name should run as a background sidecar
// rather than a finite CI job.
func (cf *ComposeFile) IsSidecar(name string) bool {
	svc, ok := cf.Services[name]
	if !ok {
		return false
	}
	if svc.XCairn.Service {
		return true
	}
	if IsPublishJob(svc) {
		return false
	}
	// Auto-detect sidecars: referenced via depends_on with service_healthy or
	// service_started (never service_completed_successfully) and defines no
	// custom build/command OR has a healthcheck.
	referencedAsDaemon := false
	for _, other := range cf.Services {
		dep, hasDep := other.DependsOn[name]
		if !hasDep {
			continue
		}
		if dep.Condition == "service_completed_successfully" {
			return false
		}
		if dep.Condition == "service_healthy" || dep.Condition == "service_started" {
			referencedAsDaemon = true
		}
	}
	if referencedAsDaemon && (svc.Healthcheck != nil || (svc.Build == nil && !svc.Command.IsSet())) {
		return true
	}
	return false
}

// SelectJobs filters services matching the trigger event, blocks publish and
// push-token jobs on MR events, includes transitive dependencies, and splits
// jobs into topologically ordered PreReleaseLevels and PublishLevels.
func (cf *ComposeFile) SelectJobs(event, refName, targetBranch, defaultBranch string) (*ExecutionPlan, error) {
	if defaultBranch == "" {
		defaultBranch = cf.XCairn.DefaultBranch
	}
	if defaultBranch == "" {
		defaultBranch = "main"
	}

	sidecarSet := make(map[string]bool)
	for name := range cf.Services {
		if cf.IsSidecar(name) {
			sidecarSet[name] = true
		}
	}

	// If top-level x-cairn.on is set and does NOT match, nothing runs (except manual).
	if len(cf.XCairn.On) > 0 && event != storage.CIEventManual {
		if !matchesTriggerList(cf.XCairn.On, event, refName, targetBranch) {
			return &ExecutionPlan{}, nil
		}
	}

	selectedJobs := make(map[string]bool)
	selectedSidecars := make(map[string]bool)

	for name, svc := range cf.Services {
		if sidecarSet[name] {
			continue
		}
		isPub := IsPublishJob(svc)
		// Security invariant: publish jobs & ephemeral push tokens NEVER run on PRs.
		if event == storage.CIEventPR && isPub {
			continue
		}
		rules := svc.XCairn.On
		if len(rules) == 0 {
			if isPub {
				rules = StringList{"push:" + defaultBranch, "tag:*"}
			} else {
				rules = StringList{"push:*", "tag:*", "pr", "manual"}
			}
		}
		if event == storage.CIEventManual || matchesTriggerList(rules, event, refName, targetBranch) {
			selectedJobs[name] = true
		}
	}

	// Expand transitive dependencies (pulling in required sidecars and prerequisite jobs).
	changed := true
	for changed {
		changed = false
		for name := range selectedJobs {
			for dep := range cf.Services[name].DependsOn {
				if sidecarSet[dep] {
					if !selectedSidecars[dep] {
						selectedSidecars[dep] = true
						changed = true
					}
					continue
				}
				// On PR events, never pull in a publish job via depends_on.
				if event == storage.CIEventPR && IsPublishJob(cf.Services[dep]) {
					continue
				}
				if !selectedJobs[dep] {
					selectedJobs[dep] = true
					changed = true
				}
			}
		}
		for sc := range selectedSidecars {
			for dep := range cf.Services[sc].DependsOn {
				if sidecarSet[dep] && !selectedSidecars[dep] {
					selectedSidecars[dep] = true
					changed = true
				}
			}
		}
	}

	// Partition selected jobs into pre-release vs publish phase.
	// Any job that transitively depends on a publish job also belongs in the publish phase.
	inPublishPhase := make(map[string]bool)
	for name := range selectedJobs {
		if IsPublishJob(cf.Services[name]) {
			inPublishPhase[name] = true
		}
	}
	changed = true
	for changed {
		changed = false
		for name := range selectedJobs {
			if inPublishPhase[name] {
				continue
			}
			for dep := range cf.Services[name].DependsOn {
				if inPublishPhase[dep] {
					inPublishPhase[name] = true
					changed = true
					break
				}
			}
		}
	}

	preSet := make(map[string]bool)
	pubSet := make(map[string]bool)
	for name := range selectedJobs {
		if inPublishPhase[name] {
			pubSet[name] = true
		} else {
			preSet[name] = true
		}
	}

	preLevels := topoLevels(cf.Services, preSet)
	pubLevels := topoLevels(cf.Services, pubSet)
	sidecars := topoFlatten(cf.Services, selectedSidecars)

	var allJobs []string
	for _, lvl := range preLevels {
		allJobs = append(allJobs, lvl...)
	}
	for _, lvl := range pubLevels {
		allJobs = append(allJobs, lvl...)
	}

	return &ExecutionPlan{
		Sidecars:         sidecars,
		PreReleaseLevels: preLevels,
		PublishLevels:    pubLevels,
		AllJobs:          allJobs,
	}, nil
}

func topoLevels(services map[string]ComposeService, subset map[string]bool) [][]string {
	if len(subset) == 0 {
		return nil
	}
	inDeg := make(map[string]int, len(subset))
	dependents := make(map[string][]string, len(subset))
	for name := range subset {
		inDeg[name] = 0
	}
	for name := range subset {
		for dep := range services[name].DependsOn {
			if subset[dep] {
				inDeg[name]++
				dependents[dep] = append(dependents[dep], name)
			}
		}
	}

	var levels [][]string
	remaining := len(subset)
	for remaining > 0 {
		var lvl []string
		for name, deg := range inDeg {
			if deg == 0 {
				lvl = append(lvl, name)
			}
		}
		if len(lvl) == 0 {
			break
		}
		slices.Sort(lvl)
		levels = append(levels, lvl)
		for _, name := range lvl {
			delete(inDeg, name)
			remaining--
			for _, dependent := range dependents[name] {
				inDeg[dependent]--
			}
		}
	}
	return levels
}

func topoFlatten(services map[string]ComposeService, subset map[string]bool) []string {
	levels := topoLevels(services, subset)
	var out []string
	for _, lvl := range levels {
		out = append(out, lvl...)
	}
	return out
}

func matchesTriggerList(rules []string, event, refName, targetBranch string) bool {
	for _, rule := range rules {
		if matchTriggerRule(rule, event, refName, targetBranch) {
			return true
		}
	}
	return false
}

func matchTriggerRule(rule, event, refName, targetBranch string) bool {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return false
	}
	kind, pattern, hasPattern := strings.Cut(rule, ":")
	kind = strings.ToLower(strings.TrimSpace(kind))
	pattern = strings.TrimSpace(pattern)

	switch kind {
	case storage.CIEventPush:
		if event != storage.CIEventPush {
			return false
		}
		if !hasPattern || pattern == "" {
			return true
		}
		return matchGlob(pattern, refName)
	case storage.CIEventTag:
		if event != storage.CIEventTag {
			return false
		}
		if !hasPattern || pattern == "" {
			return true
		}
		return matchGlob(pattern, refName)
	case storage.CIEventPR, "mr":
		if event != storage.CIEventPR {
			return false
		}
		if !hasPattern || pattern == "" {
			return true
		}
		return matchGlob(pattern, targetBranch)
	case storage.CIEventManual:
		return event == storage.CIEventManual
	default:
		return false
	}
}

// matchGlob matches s against pattern supporting `*` (including across `/`)
// and `?`.
func matchGlob(pattern, s string) bool {
	if pattern == "*" || pattern == "**" {
		return true
	}
	// If pattern contains no wildcards, exact match.
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == s
	}
	// Handle patterns with `/` using path.Match when there's no `**`, falling
	// back to a simple wildcard matcher that lets `*` cross `/` (e.g. feature/*).
	if strings.HasSuffix(pattern, "/*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(s, prefix)
	}
	if ok, err := path.Match(pattern, s); err == nil && ok {
		return true
	}
	return wildcardMatch(pattern, s)
}

func wildcardMatch(pattern, s string) bool {
	p, i := 0, 0
	starIdx, matchIdx := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case p < len(pattern) && pattern[p] == '*':
			starIdx = p
			matchIdx = i
			p++
		case starIdx != -1:
			p = starIdx + 1
			matchIdx++
			i = matchIdx
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
