package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimiddleware"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/registry/internal/config"
	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// WhoIsClient resolves Tailscale peer identity and capabilities for an incoming
// connection's remote address. *local.Client satisfies this interface.
type WhoIsClient interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

var _ WhoIsClient = (*local.Client)(nil)

// PeerIdentity captures the authenticated Tailscale peer resolved via WhoIs.
type PeerIdentity struct {
	LoginName   string
	DisplayName string
	NodeName    string
	NodeID      string
	Tags        []string
}

type (
	peerIdentityContextKey struct{}
	rulesContextKey        struct{}
)

// WithPeerIdentity returns a derived context carrying the Tailscale peer identity.
func WithPeerIdentity(ctx context.Context, id PeerIdentity) context.Context {
	return context.WithValue(ctx, peerIdentityContextKey{}, id)
}

// PeerIdentityFromContext retrieves the Tailscale peer identity attached by
// Authorizer.Authorize, if present.
func PeerIdentityFromContext(ctx context.Context) (PeerIdentity, bool) {
	id, ok := ctx.Value(peerIdentityContextKey{}).(PeerIdentity)
	return id, ok
}

func peerIdentityFromWhoIs(who *apitype.WhoIsResponse) PeerIdentity {
	var id PeerIdentity
	if who.UserProfile != nil {
		id.LoginName = who.UserProfile.LoginName
		id.DisplayName = who.UserProfile.DisplayName
	}
	if who.Node != nil {
		id.NodeName = strings.TrimSuffix(who.Node.Name, ".")
		if id.NodeName == "" {
			id.NodeName = who.Node.ComputedName
		}
		if who.Node.StableID != "" {
			id.NodeID = string(who.Node.StableID)
		} else if who.Node.ID != 0 {
			id.NodeID = strconv.FormatInt(int64(who.Node.ID), 10)
		}
		id.Tags = slices.Clone(who.Node.Tags)
	}
	return id
}

// CapabilityRule describes one entry in the Tailscale app capability grant array.
//
// Supported roles expand to action sets:
//   - "reader": pull, catalog
//   - "writer": pull, push, catalog
//   - "admin":  pull, push, delete, catalog
//
// Supported actions are "pull", "push", "delete", and "catalog". When both role
// and actions are provided, their permitted actions are unioned.
//
// When repos is omitted (nil), it defaults to ["**"] so rules such as
// {"role": "admin"} or {"actions": ["pull"]} apply across all repositories.
// An explicit empty list ("repos": []) matches no repositories.
type CapabilityRule struct {
	Repos   []string `json:"repos,omitempty"`
	Actions []string `json:"actions,omitempty"`
	Role    string   `json:"role,omitempty"`
}

type ociAction uint8

const (
	actionPull ociAction = 1 << iota
	actionPush
	actionDelete
	actionCatalog
	actionDiscover
)

type parsedRule struct {
	actions ociAction
	repos   []string
}

func parseCapabilityRule(raw tailcfg.RawMessage) (parsedRule, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()

	var rule CapabilityRule
	if err := dec.Decode(&rule); err != nil {
		return parsedRule{}, fmt.Errorf("decode capability rule: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return parsedRule{}, errors.New("capability rule contains trailing data")
	}

	var actions ociAction
	switch rule.Role {
	case "":
	case "reader":
		actions |= actionPull | actionCatalog
	case "writer":
		actions |= actionPull | actionPush | actionCatalog
	case "admin":
		actions |= actionPull | actionPush | actionDelete | actionCatalog
	default:
		return parsedRule{}, fmt.Errorf("unknown role %q", rule.Role)
	}

	for _, name := range rule.Actions {
		switch name {
		case "pull":
			actions |= actionPull
		case "push":
			actions |= actionPush
		case "delete":
			actions |= actionDelete
		case "catalog":
			actions |= actionCatalog
		default:
			return parsedRule{}, fmt.Errorf("unknown action %q", name)
		}
	}
	if actions == 0 {
		return parsedRule{}, errors.New("capability rule grants no actions")
	}

	var repos []string
	if rule.Repos == nil {
		repos = []string{"**"}
	} else {
		repos = make([]string, len(rule.Repos))
		for i, pattern := range rule.Repos {
			if err := config.ValidateRepositoryPattern(pattern); err != nil {
				return parsedRule{}, fmt.Errorf("invalid repository glob %q: %w", pattern, err)
			}
			repos[i] = pattern
		}
	}

	return parsedRule{actions: actions, repos: repos}, nil
}

func (r parsedRule) canGrantAnything() bool {
	if r.actions&actionCatalog != 0 {
		return true
	}
	return r.actions&(actionPull|actionPush|actionDelete) != 0 && len(r.repos) > 0
}

func (r parsedRule) allows(action ociAction, repo string) bool {
	if action == actionDiscover {
		return r.canGrantAnything()
	}
	if r.actions&action == 0 {
		return false
	}
	if action == actionCatalog {
		return true
	}
	for _, pattern := range r.repos {
		if config.MatchRepository(pattern, repo) {
			return true
		}
	}
	return false
}

func rulesPermit(rules []parsedRule, action ociAction, repo string) bool {
	for _, rule := range rules {
		if rule.allows(action, repo) {
			return true
		}
	}
	return false
}

// Authorizer authenticates Tailscale peers via WhoIs and optionally enforces
// Tailscale ACL app capability grants on OCI /v2 requests. It implements
// ociserver.Authorizer and wraps registries via Wrap using
// ocimiddleware.AccessCheckerContext.
type Authorizer struct {
	client              WhoIsClient
	capKey              tailcfg.PeerCapability
	enforceCapabilities bool
	logger              *slog.Logger
}

var _ ociserver.Authorizer = (*Authorizer)(nil)

// NewAuthorizer constructs a Tailscale WhoIs authorizer. If capKey is empty, it
// defaults to config.DefaultTailscaleCapability.
func NewAuthorizer(client WhoIsClient, capKey string, enforceCapabilities bool, logger *slog.Logger) (*Authorizer, error) {
	if client == nil {
		return nil, errors.New("whois client must not be nil")
	}
	if capKey == "" {
		capKey = config.DefaultTailscaleCapability
	}
	if err := config.ValidateTailscaleCapability(capKey); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Authorizer{
		client:              client,
		capKey:              tailcfg.PeerCapability(capKey),
		enforceCapabilities: enforceCapabilities,
		logger:              logger,
	}, nil
}

// Wrap returns a registry secured by this Authorizer. When capability
// enforcement is enabled, every OCI operation (including cross-repo mounts and
// per-repository /v2/_catalog filtering) is enforced via
// ocimiddleware.AccessCheckerContext. Optional capabilities such as
// oci.TagHistory are preserved by ociserver.WithAuthorizer.
func (a *Authorizer) Wrap(backend oci.Registry) oci.Registry {
	if a.enforceCapabilities {
		backend = ocimiddleware.AccessCheckerContext(backend, a.checkAccess)
	}
	return ociserver.WithAuthorizer(backend, a)
}

// WrapUI wraps an HTTP UI handler (such as ociui) with Tailscale WhoIs
// authentication and, when EnforceCapabilities is enabled, attaches the peer's
// parsed capability rules to the request context so underlying registry calls
// (catalog filtering, browsing, and optional management actions) are enforced
// by ocimiddleware.AccessCheckerContext.
func (a *Authorizer) WrapUI(ui http.Handler) http.Handler {
	if ui == nil {
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := a.client.WhoIs(r.Context(), r.RemoteAddr)
		if err != nil || who == nil {
			a.logger.WarnContext(r.Context(), "tailscale ui whois failed", "remote_addr", r.RemoteAddr, "error", err)
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}

		peer := peerIdentityFromWhoIs(who)
		ctx := WithPeerIdentity(r.Context(), peer)

		if a.enforceCapabilities {
			rules := a.parseRules(ctx, peer, who.CapMap[a.capKey])
			if !rulesPermit(rules, actionDiscover, "") {
				a.logger.WarnContext(ctx, "tailscale ui request denied: insufficient capability",
					"peer", peer.LoginName, "node", peer.NodeName, "method", r.Method, "path", r.URL.Path, "capability", string(a.capKey))
				http.Error(w, "access denied", http.StatusForbidden)
				return
			}
			ctx = context.WithValue(ctx, rulesContextKey{}, rules)
		}

		ui.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Authorize implements ociserver.Authorizer, authenticating incoming requests
// via Tailscale WhoIs, attaching PeerIdentity (and parsed capability rules when
// enforcement is enabled) to the request context, and gating /v2/ discovery.
func (a *Authorizer) Authorize(w http.ResponseWriter, r *http.Request, repo, _ string, next http.Handler) {
	who, err := a.client.WhoIs(r.Context(), r.RemoteAddr)
	if err != nil || who == nil {
		a.logger.WarnContext(r.Context(), "tailscale whois failed", "remote_addr", r.RemoteAddr, "error", err)
		ociserver.DeniedError("").ServeHTTP(w, r)
		return
	}

	peer := peerIdentityFromWhoIs(who)
	ctx := WithPeerIdentity(r.Context(), peer)

	if !a.enforceCapabilities {
		next.ServeHTTP(w, r.WithContext(ctx))
		return
	}

	rules := a.parseRules(ctx, peer, who.CapMap[a.capKey])
	ctx = context.WithValue(ctx, rulesContextKey{}, rules)

	// /v2/ discovery does not invoke a Registry method, so gate it here.
	if repo == "" && r.URL.Path == "/v2/" {
		if (r.Method != http.MethodGet && r.Method != http.MethodHead) || !rulesPermit(rules, actionDiscover, "") {
			a.logger.WarnContext(ctx, "tailscale request denied: insufficient capability",
				"peer", peer.LoginName, "node", peer.NodeName, "method", r.Method, "path", r.URL.Path, "capability", string(a.capKey))
			ociserver.DeniedError("").ServeHTTP(w, r)
			return
		}
	}

	next.ServeHTTP(w, r.WithContext(ctx))
}

func (a *Authorizer) checkAccess(ctx context.Context, repo string, access ocimiddleware.AccessKind) error {
	rules, ok := ctx.Value(rulesContextKey{}).([]parsedRule)
	if !ok {
		return ociserver.DeniedError("")
	}

	var action ociAction
	checkRepo := repo
	switch {
	case access == ocimiddleware.AccessList && repo == "*":
		action = actionCatalog
		checkRepo = ""
	case access == ocimiddleware.AccessRead || access == ocimiddleware.AccessList:
		action = actionPull
	case access == ocimiddleware.AccessWrite:
		action = actionPush
	case access == ocimiddleware.AccessDelete:
		action = actionDelete
	default:
		return ociserver.DeniedError("")
	}

	if rulesPermit(rules, action, checkRepo) {
		return nil
	}

	peer, _ := PeerIdentityFromContext(ctx)
	a.logger.WarnContext(ctx, "tailscale request denied: insufficient capability",
		"peer", peer.LoginName, "node", peer.NodeName, "repo", repo, "access", access, "capability", string(a.capKey))
	return ociserver.DeniedError("")
}

func (a *Authorizer) parseRules(ctx context.Context, peer PeerIdentity, rawRules []tailcfg.RawMessage) []parsedRule {
	if len(rawRules) == 0 {
		return nil
	}
	rules := make([]parsedRule, 0, len(rawRules))
	for i, raw := range rawRules {
		rule, err := parseCapabilityRule(raw)
		if err != nil {
			a.logger.WarnContext(ctx, "ignoring invalid tailscale capability rule",
				"peer", peer.LoginName, "node", peer.NodeName, "capability", string(a.capKey), "index", i, "error", err)
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}
