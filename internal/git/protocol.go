package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/ohseeeye/cairn/internal/auth"
)

const (
	serviceUploadPack  = "git-upload-pack"
	serviceReceivePack = "git-receive-pack"
	defaultAgent       = "cairn/1"
	zeroOIDHex         = "0000000000000000000000000000000000000000"
)

// PushEvent describes a successfully applied non-deletion Git ref update.
type PushEvent struct {
	OCIRepo     string
	DisplayName string
	Ref         string
	OldOID      string
	NewOID      string
	User        string
}

// Service implements transport-agnostic Git wire protocol operations
// (Smart Protocol v1 and v2 upload-pack + v1 receive-pack) backed by an OCI
// [Store]. Both Smart HTTP and future SSH transports delegate directly to it.
type Service struct {
	Store               *Store
	Agent               string
	KeyStore            auth.KeyStore
	ExternalURL         string
	RequireSignedPushes bool
	OnPush              func(ctx context.Context, ev PushEvent)
}

// NewService creates a Git protocol service backed by store.
func NewService(store *Store) *Service {
	return &Service{
		Store: store,
		Agent: defaultAgent,
	}
}

func (s *Service) agent() string {
	if s.Agent != "" {
		return s.Agent
	}
	return defaultAgent
}

// AdvertiseRefs writes the protocol ref/capability advertisement for service
// ("git-upload-pack" or "git-receive-pack"). Protocol v2 applies to
// git-upload-pack only; git-receive-pack always uses protocol v1 per Git spec.
func (s *Service) AdvertiseRefs(ctx context.Context, ociRepo, service string, protoVersion int, w io.Writer) error {
	if service == serviceUploadPack && protoVersion == 2 {
		for _, line := range []string{
			"version 2\n",
			"agent=" + s.agent() + "\n",
			"ls-refs=unborn\n",
			"fetch=shallow\n",
			"bundle-uri\n",
			"object-format=sha1\n",
		} {
			if err := writePktString(w, line); err != nil {
				return err
			}
		}
		return writeFlush(w)
	}

	st, _, err := s.Store.LoadState(ctx, ociRepo)
	if err != nil {
		return err
	}

	if service == serviceReceivePack {
		caps := "report-status delete-refs atomic ofs-delta side-band-64k quiet object-format=sha1 agent=" + s.agent()
		if st == nil || len(st.Refs) == 0 {
			if err := writePktString(w, zeroOIDHex+" capabilities^{}\x00"+caps+"\n"); err != nil {
				return err
			}
			return writeFlush(w)
		}
		names := SortedRefNames(st.Refs)
		for i, ref := range names {
			line := st.Refs[ref] + " " + ref
			if i == 0 {
				line += "\x00" + caps
			}
			if err := writePktString(w, line+"\n"); err != nil {
				return err
			}
		}
		return writeFlush(w)
	}

	// Protocol v1 git-upload-pack advertisement.
	capsParts := []string{
		"multi_ack_detailed",
		"side-band-64k",
		"side-band",
		"ofs-delta",
		"shallow",
		"no-progress",
		"include-tag",
		"object-format=sha1",
	}
	headTarget := "refs/heads/main"
	if st != nil && st.Head != "" {
		headTarget = st.Head
	}
	if st != nil && st.Refs[headTarget] != "" {
		capsParts = append(capsParts, "symref=HEAD:"+headTarget)
	}
	capsParts = append(capsParts, "agent="+s.agent())
	caps := strings.Join(capsParts, " ")

	if st == nil || len(st.Refs) == 0 {
		if err := writePktString(w, zeroOIDHex+" capabilities^{}\x00"+caps+"\n"); err != nil {
			return err
		}
		return writeFlush(w)
	}

	objStore := s.Store.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	first := true
	emit := func(oid, ref string) error {
		line := oid + " " + ref
		if first {
			line += "\x00" + caps
			first = false
		}
		return writePktString(w, line+"\n")
	}

	if headOID := st.Refs[headTarget]; headOID != "" {
		if err := emit(headOID, "HEAD"); err != nil {
			return err
		}
	}
	for _, ref := range SortedRefNames(st.Refs) {
		oid := st.Refs[ref]
		if err := emit(oid, ref); err != nil {
			return err
		}
		if strings.HasPrefix(ref, "refs/tags/") {
			if peeled, ok := peelTag(objStore, plumbing.NewHash(oid)); ok {
				if err := emit(peeled.String(), ref+"^{}"); err != nil {
					return err
				}
			}
		}
	}
	return writeFlush(w)
}

// UploadPackOptions supplies optional per-request callbacks for [Service.UploadPackWithOptions].
type UploadPackOptions struct {
	// BundleURI builds the externally reachable download URL for a repository's
	// pre-built Git v2 bundle when clients invoke Protocol v2 command=bundle-uri.
	BundleURI func(BundleEntry) string
}

// UploadPack executes a git-upload-pack session (Protocol v1 or v2).
// When stateless is true (Smart HTTP), UploadPack reads commands until EOF;
// when stateless is false (SSH), UploadPack runs the interactive session loop.
func (s *Service) UploadPack(ctx context.Context, ociRepo string, protoVersion int, stateless bool, r io.Reader, w io.Writer) error {
	return s.UploadPackWithOptions(ctx, ociRepo, protoVersion, stateless, r, w, nil)
}

// UploadPackWithOptions behaves like [Service.UploadPack] with optional
// protocol callbacks (such as bundle-uri URL generation).
func (s *Service) UploadPackWithOptions(ctx context.Context, ociRepo string, protoVersion int, stateless bool, r io.Reader, w io.Writer, opts *UploadPackOptions) error {
	if protoVersion == 2 {
		return s.uploadPackV2(ctx, ociRepo, stateless, r, w, opts)
	}
	return s.uploadPackV1(ctx, ociRepo, stateless, r, w)
}

const maxProtocolItems = 16_384

func (s *Service) uploadPackV2(ctx context.Context, ociRepo string, stateless bool, r io.Reader, w io.Writer, opts *UploadPackOptions) error {
	for {
		var cmd string
		var args []string
		inArgs := false
		sawCommand := false

		for {
			kind, data, err := readPkt(r)
			if err != nil {
				if errors.Is(err, io.EOF) {
					if !sawCommand {
						return nil
					}
					return io.ErrUnexpectedEOF
				}
				return err
			}
			switch kind {
			case pktFlush:
				goto runCmd
			case pktDelim:
				inArgs = true
			case pktData:
				line := strings.TrimSuffix(string(data), "\n")
				if !inArgs {
					if rest, ok := strings.CutPrefix(line, "command="); ok {
						cmd = rest
						sawCommand = true
					}
					// Ignore client capabilities such as agent=... / object-format=sha1.
				} else {
					if len(args) >= maxProtocolItems {
						return fmt.Errorf("too many protocol v2 arguments (limit %d)", maxProtocolItems)
					}
					args = append(args, line)
				}
			}
		}

	runCmd:
		if !sawCommand {
			if stateless {
				return nil
			}
			continue
		}
		switch cmd {
		case "ls-refs":
			if err := s.handleV2LsRefs(ctx, ociRepo, args, w); err != nil {
				return err
			}
		case "fetch":
			if err := s.handleV2Fetch(ctx, ociRepo, args, w); err != nil {
				return err
			}
		case "bundle-uri":
			if err := s.handleV2BundleURI(ctx, ociRepo, opts, w); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported protocol v2 command %q", cmd)
		}
		if stateless {
			return nil
		}
	}
}

func (s *Service) handleV2LsRefs(ctx context.Context, ociRepo string, args []string, w io.Writer) error {
	var (
		peel     bool
		symrefs  bool
		unborn   bool
		prefixes []string
	)
	for _, arg := range args {
		switch {
		case arg == "peel":
			peel = true
		case arg == "symrefs":
			symrefs = true
		case arg == "unborn":
			unborn = true
		case strings.HasPrefix(arg, "ref-prefix "):
			prefixes = append(prefixes, strings.TrimPrefix(arg, "ref-prefix "))
		}
	}

	matchPrefix := func(ref string) bool {
		if len(prefixes) == 0 {
			return true
		}
		for _, p := range prefixes {
			if strings.HasPrefix(ref, p) {
				return true
			}
		}
		return false
	}

	st, _, err := s.Store.LoadState(ctx, ociRepo)
	if err != nil {
		return err
	}

	headTarget := "refs/heads/main"
	if st != nil && st.Head != "" {
		headTarget = st.Head
	}

	if matchPrefix("HEAD") {
		if st != nil && st.Refs[headTarget] != "" {
			line := st.Refs[headTarget] + " HEAD"
			if symrefs {
				line += " symref-target:" + headTarget
			}
			if err := writePktString(w, line+"\n"); err != nil {
				return err
			}
		} else if unborn {
			line := "unborn HEAD"
			if symrefs {
				line += " symref-target:" + headTarget
			}
			if err := writePktString(w, line+"\n"); err != nil {
				return err
			}
		}
	}

	if st != nil && len(st.Refs) > 0 {
		var objStore *ObjectStore
		if peel {
			objStore = s.Store.OpenObjectStore(ctx, ociRepo, st.Packs)
			defer func() { _ = objStore.Close() }()
		}
		for _, ref := range SortedRefNames(st.Refs) {
			if !matchPrefix(ref) {
				continue
			}
			oid := st.Refs[ref]
			line := oid + " " + ref
			if peel && strings.HasPrefix(ref, "refs/tags/") {
				if peeled, ok := peelTag(objStore, plumbing.NewHash(oid)); ok {
					line += " peeled:" + peeled.String()
				}
			}
			if err := writePktString(w, line+"\n"); err != nil {
				return err
			}
		}
	}
	return writeFlush(w)
}

func (s *Service) handleV2BundleURI(ctx context.Context, ociRepo string, opts *UploadPackOptions, w io.Writer) error {
	if opts != nil && opts.BundleURI != nil {
		st, _, err := s.Store.LoadState(ctx, ociRepo)
		if err != nil {
			return err
		}
		if st != nil && st.Bundle != nil && st.Bundle.Digest != "" {
			if uri := opts.BundleURI(*st.Bundle); uri != "" {
				lines := []string{
					"bundle.version=1\n",
					"bundle.mode=all\n",
					"bundle.heuristic=creationToken\n",
					"bundle.base.uri=" + uri + "\n",
					"bundle.base.creationtoken=" + strconv.FormatInt(st.Bundle.CreationToken, 10) + "\n",
				}
				for _, line := range lines {
					if err := writePktString(w, line); err != nil {
						return err
					}
				}
			}
		}
	}
	return writeFlush(w)
}

func isValidSHA1Hex(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Service) handleV2Fetch(ctx context.Context, ociRepo string, args []string, w io.Writer) error {
	var (
		wants          []plumbing.Hash
		haves          []plumbing.Hash
		clientShallows []plumbing.Hash
		depth          int
		done           bool
		includeTag     bool
	)
	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "want "):
			if len(wants) >= maxProtocolItems {
				return fmt.Errorf("too many want lines (limit %d)", maxProtocolItems)
			}
			hexOID := strings.TrimPrefix(arg, "want ")
			if !isValidSHA1Hex(hexOID) {
				return fmt.Errorf("invalid want OID %q", hexOID)
			}
			wants = append(wants, plumbing.NewHash(hexOID))
		case strings.HasPrefix(arg, "have "):
			if len(haves) >= maxProtocolItems {
				return fmt.Errorf("too many have lines (limit %d)", maxProtocolItems)
			}
			hexOID := strings.TrimPrefix(arg, "have ")
			if !isValidSHA1Hex(hexOID) {
				return fmt.Errorf("invalid have OID %q", hexOID)
			}
			haves = append(haves, plumbing.NewHash(hexOID))
		case strings.HasPrefix(arg, "shallow "):
			if len(clientShallows) >= maxProtocolItems {
				return fmt.Errorf("too many shallow lines (limit %d)", maxProtocolItems)
			}
			hexOID := strings.TrimPrefix(arg, "shallow ")
			if !isValidSHA1Hex(hexOID) {
				return fmt.Errorf("invalid shallow OID %q", hexOID)
			}
			clientShallows = append(clientShallows, plumbing.NewHash(hexOID))
		case strings.HasPrefix(arg, "deepen "):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "deepen "))
			if err != nil || n < 0 {
				return fmt.Errorf("invalid deepen value %q", arg)
			}
			depth = n
		case arg == "done":
			done = true
		case arg == "include-tag":
			includeTag = true
		}
	}

	st, _, err := s.Store.LoadState(ctx, ociRepo)
	if err != nil {
		return err
	}
	if st == nil {
		return errors.New("repository not found")
	}

	objStore := s.Store.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	var knownHaves []plumbing.Hash
	for _, h := range haves {
		if objStore.HasEncodedObject(h) == nil {
			knownHaves = append(knownHaves, h)
		}
	}

	if !done {
		if err := writePktString(w, "acknowledgments\n"); err != nil {
			return err
		}
		if len(knownHaves) == 0 && len(haves) > 0 {
			if err := writePktString(w, "NAK\n"); err != nil {
				return err
			}
			return writeFlush(w)
		}
		for _, h := range knownHaves {
			if err := writePktString(w, "ACK "+h.String()+"\n"); err != nil {
				return err
			}
		}
		if err := writePktString(w, "ready\n"); err != nil {
			return err
		}
		if err := writeDelim(w); err != nil {
			return err
		}
	}

	objs, shallowInfo, err := collectObjects(objStore, wants, knownHaves, clientShallows, depth, includeTag, st.Refs)
	if err != nil {
		return err
	}

	if depth > 0 || len(shallowInfo.Shallows) > 0 || len(shallowInfo.Unshallows) > 0 {
		if err := writePktString(w, "shallow-info\n"); err != nil {
			return err
		}
		for _, h := range shallowInfo.Shallows {
			if err := writePktString(w, "shallow "+h.String()+"\n"); err != nil {
				return err
			}
		}
		for _, h := range shallowInfo.Unshallows {
			if err := writePktString(w, "unshallow "+h.String()+"\n"); err != nil {
				return err
			}
		}
		if err := writeDelim(w); err != nil {
			return err
		}
	}

	if err := writePktString(w, "packfile\n"); err != nil {
		return err
	}
	sb := newSidebandWriter(w, sidebandPack, maxSidebandData)
	enc := packfile.NewEncoder(sb, objStore, false /* OFS_DELTA */)
	if _, err := enc.Encode(objs, defaultPackWindow); err != nil {
		return err
	}
	return writeFlush(w)
}

func (s *Service) uploadPackV1(ctx context.Context, ociRepo string, stateless bool, r io.Reader, w io.Writer) error {
	var (
		wants          []plumbing.Hash
		clientShallows []plumbing.Hash
		depth          int
		caps           = make(map[string]bool)
	)

	// 1. Read want / shallow / deepen lines up to flush.
	for {
		kind, data, err := readPkt(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if kind == pktFlush {
			break
		}
		if kind != pktData {
			continue
		}
		line := strings.TrimSuffix(string(data), "\n")
		switch {
		case strings.HasPrefix(line, "want "):
			if len(wants) >= maxProtocolItems {
				return fmt.Errorf("too many want lines (limit %d)", maxProtocolItems)
			}
			rest := strings.TrimPrefix(line, "want ")
			parts := strings.Fields(rest)
			if len(parts) == 0 || !isValidSHA1Hex(parts[0]) {
				return fmt.Errorf("invalid want OID in %q", line)
			}
			wants = append(wants, plumbing.NewHash(parts[0]))
			for _, c := range parts[1:] {
				caps[c] = true
			}
		case strings.HasPrefix(line, "shallow "):
			if len(clientShallows) >= maxProtocolItems {
				return fmt.Errorf("too many shallow lines (limit %d)", maxProtocolItems)
			}
			hexOID := strings.TrimPrefix(line, "shallow ")
			if !isValidSHA1Hex(hexOID) {
				return fmt.Errorf("invalid shallow OID %q", hexOID)
			}
			clientShallows = append(clientShallows, plumbing.NewHash(hexOID))
		case strings.HasPrefix(line, "deepen "):
			n, err := strconv.Atoi(strings.TrimPrefix(line, "deepen "))
			if err != nil || n < 0 {
				return fmt.Errorf("invalid deepen value %q", line)
			}
			depth = n
		}
	}
	if len(wants) == 0 {
		return nil
	}

	st, _, err := s.Store.LoadState(ctx, ociRepo)
	if err != nil {
		return err
	}
	if st == nil {
		return errors.New("repository not found")
	}

	objStore := s.Store.OpenObjectStore(ctx, ociRepo, st.Packs)
	defer func() { _ = objStore.Close() }()

	// If deepen was requested, send shallow/unshallow lines + flush before reading haves.
	if depth > 0 {
		_, shallowInfo, err := collectObjects(objStore, wants, nil, clientShallows, depth, false, nil)
		if err != nil {
			return err
		}
		for _, h := range shallowInfo.Shallows {
			if err := writePktString(w, "shallow "+h.String()+"\n"); err != nil {
				return err
			}
		}
		for _, h := range shallowInfo.Unshallows {
			if err := writePktString(w, "unshallow "+h.String()+"\n"); err != nil {
				return err
			}
		}
		if err := writeFlush(w); err != nil {
			return err
		}
	}

	// 2. Read have lines until "done" or flush/EOF.
	var haves []plumbing.Hash
	done := false
	sawPostFlush := false
	for {
		kind, data, err := readPkt(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		sawPostFlush = true
		if kind == pktFlush {
			if stateless {
				break
			}
			// Stateful round without done: acknowledge known haves and NAK.
			for _, h := range haves {
				if objStore.HasEncodedObject(h) == nil && caps["multi_ack_detailed"] {
					if err := writePktString(w, "ACK "+h.String()+" common\n"); err != nil {
						return err
					}
				}
			}
			if err := writePktString(w, "NAK\n"); err != nil {
				return err
			}
			continue
		}
		if kind != pktData {
			continue
		}
		line := strings.TrimSuffix(string(data), "\n")
		if line == "done" {
			done = true
			break
		}
		if rest, ok := strings.CutPrefix(line, "have "); ok {
			if len(haves) >= maxProtocolItems {
				return fmt.Errorf("too many have lines (limit %d)", maxProtocolItems)
			}
			hexOID := strings.TrimSpace(rest)
			if !isValidSHA1Hex(hexOID) {
				return fmt.Errorf("invalid have OID %q", hexOID)
			}
			haves = append(haves, plumbing.NewHash(hexOID))
		}
	}

	// In stateless HTTP v1, a deepen-only request ends with EOF right after
	// the want/deepen flush; the client expects ONLY the shallow list + flush.
	if stateless && depth > 0 && !sawPostFlush {
		return nil
	}

	var knownHaves []plumbing.Hash
	for _, h := range haves {
		if objStore.HasEncodedObject(h) == nil {
			knownHaves = append(knownHaves, h)
		}
	}

	if !done {
		if caps["multi_ack_detailed"] {
			for _, h := range knownHaves {
				if err := writePktString(w, "ACK "+h.String()+" common\n"); err != nil {
					return err
				}
			}
		}
		return writePktString(w, "NAK\n")
	}

	if len(knownHaves) > 0 {
		if err := writePktString(w, "ACK "+knownHaves[len(knownHaves)-1].String()+"\n"); err != nil {
			return err
		}
	} else {
		if err := writePktString(w, "NAK\n"); err != nil {
			return err
		}
	}

	objs, _, err := collectObjects(objStore, wants, knownHaves, clientShallows, depth, caps["include-tag"], st.Refs)
	if err != nil {
		return err
	}

	packDst := w
	useSideband := false
	if caps["side-band-64k"] {
		packDst = newSidebandWriter(w, sidebandPack, maxSidebandData)
		useSideband = true
	} else if caps["side-band"] {
		packDst = newSidebandWriter(w, sidebandPack, 995)
		useSideband = true
	}

	enc := packfile.NewEncoder(packDst, objStore, false /* OFS_DELTA */)
	if _, err := enc.Encode(objs, defaultPackWindow); err != nil {
		return err
	}
	if useSideband {
		return writeFlush(w)
	}
	return nil
}

type refCommand struct {
	OldOID  string
	NewOID  string
	RefName string
}

type refResult struct {
	RefName string
	Err     string
}

// ReceivePack executes a git-receive-pack session, streaming the incoming pack
// to OCI storage, verifying object connectivity, atomically updating _refs via
// CAS, triggering compaction when the pack threshold is reached, and writing
// report-status back to the client.
func (s *Service) ReceivePack(ctx context.Context, ociRepo, displayName string, pusher auth.Principal, r io.Reader, w io.Writer) error {
	return s.ReceivePackWithBaseURL(ctx, ociRepo, displayName, s.ExternalURL, pusher, r, w)
}

// ReceivePackWithBaseURL behaves like [Service.ReceivePack] while using
// baseURL (if non-empty) to emit sideband pull-request creation hints when new
// non-default branches are pushed.
func (s *Service) ReceivePackWithBaseURL(ctx context.Context, ociRepo, displayName, baseURL string, pusher auth.Principal, r io.Reader, w io.Writer) error {
	var (
		cmds []refCommand
		caps = make(map[string]bool)
	)

	// 1. Read ref update commands until flush.
	for {
		kind, data, err := readPkt(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
		if kind == pktFlush {
			break
		}
		if kind != pktData {
			continue
		}
		raw := string(data)
		if before, after, hasNul := strings.Cut(raw, "\x00"); hasNul {
			raw = before
			for _, c := range strings.Fields(after) {
				caps[c] = true
			}
		}
		line := strings.TrimSuffix(raw, "\n")
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			return fmt.Errorf("invalid receive-pack command %q", line)
		}
		if !isValidSHA1Hex(parts[0]) || !isValidSHA1Hex(parts[1]) {
			return fmt.Errorf("invalid object ID in receive-pack command %q", line)
		}
		if len(cmds) >= maxProtocolItems {
			return fmt.Errorf("too many receive-pack commands (limit %d)", maxProtocolItems)
		}
		cmds = append(cmds, refCommand{
			OldOID:  parts[0],
			NewOID:  parts[1],
			RefName: parts[2],
		})
	}
	if len(cmds) == 0 {
		return nil
	}

	writeReport := func(unpackErr string, results []refResult) error {
		if !caps["report-status"] {
			return nil
		}
		var buf bytes.Buffer
		if unpackErr == "" {
			_ = writePktString(&buf, "unpack ok\n")
		} else {
			_ = writePktString(&buf, "unpack "+sanitizeStatusMsg(unpackErr)+"\n")
		}
		for _, res := range results {
			if res.Err == "" {
				_ = writePktString(&buf, "ok "+res.RefName+"\n")
			} else {
				_ = writePktString(&buf, "ng "+res.RefName+" "+sanitizeStatusMsg(res.Err)+"\n")
			}
		}
		_ = writeFlush(&buf)

		if caps["side-band-64k"] {
			sb := newSidebandWriter(w, sidebandPack, maxSidebandData)
			if _, err := sb.Write(buf.Bytes()); err != nil {
				return err
			}
			return writeFlush(w)
		}
		_, err := w.Write(buf.Bytes())
		return err
	}

	// Determine whether a packfile stream follows (any non-delete command).
	needPack := false
	for _, c := range cmds {
		if c.NewOID != zeroOIDHex {
			needPack = true
			break
		}
	}

	// Open current repo packs for thin-pack resolution and connectivity checks.
	initialState, _, err := s.Store.LoadState(ctx, ociRepo)
	if err != nil {
		return writeReport(err.Error(), failAll(cmds, "storage error"))
	}
	var existingPacks []PackEntry
	if initialState != nil {
		existingPacks = initialState.Packs
	}
	existingStore := s.Store.OpenObjectStore(ctx, ociRepo, existingPacks)
	defer func() { _ = existingStore.Close() }()

	var newPack *PackEntry
	packCommitted := false
	defer func() {
		if !packCommitted && newPack != nil && !packDigestReferenced(existingPacks, newPack.PackDigest) {
			cleanCtx := context.WithoutCancel(ctx)
			_ = s.Store.Registry().DeleteBlob(cleanCtx, ociRepo, newPack.PackDigest)
			if newPack.IdxDigest != "" {
				_ = s.Store.Registry().DeleteBlob(cleanCtx, ociRepo, newPack.IdxDigest)
			}
		}
	}()
	if needPack {
		newPack, err = s.Store.IngestPack(ctx, ociRepo, r, existingStore)
		if err != nil {
			return writeReport(err.Error(), failAll(cmds, "unpack failed"))
		}
	}

	// Verify ref names and object connectivity across existing + new pack.
	combinedPacks := existingPacks
	if newPack != nil {
		combinedPacks = append(append([]PackEntry(nil), existingPacks...), *newPack)
	}
	combinedStore := s.Store.OpenObjectStore(ctx, ociRepo, combinedPacks)
	defer func() { _ = combinedStore.Close() }()

	var newOIDs []plumbing.Hash
	for _, c := range cmds {
		if err := validateRefName(c.RefName); err != nil {
			if caps["atomic"] {
				return writeReport("", failAll(cmds, err.Error()))
			}
		}
		if c.NewOID != zeroOIDHex {
			newOIDs = append(newOIDs, plumbing.NewHash(c.NewOID))
		}
	}
	if err := verifyConnectivity(combinedStore, existingStore, newOIDs); err != nil {
		return writeReport(err.Error(), failAll(cmds, "missing objects"))
	}

	// Optional signed-push enforcement: verify every newly pushed commit and
	// annotated tag using lossless raw object stripping and confirm the signing
	// principal holds ActionPush on ociRepo.
	sigErrors := make(map[int]string)
	if s.RequireSignedPushes {
		_ = pusher
		checkSigner := func(info SignatureInfo, kind string) string {
			if info.Status != SigStatusVerified {
				reason := kind + " must have a verified signature"
				if info.Reason != "" {
					reason += ": " + info.Reason
				}
				return reason
			}
			if s.KeyStore != nil {
				sp, ok := s.KeyStore.ResolveSignerPrincipal(info.Signer)
				if !ok {
					return fmt.Sprintf("signing user %q is not an active user", info.Signer)
				}
				if !sp.Can(ociRepo, auth.ActionPush) {
					return fmt.Sprintf("signing user %q lacks push permission on %s", info.Signer, displayName)
				}
			}
			return ""
		}

		for i, c := range cmds {
			if c.NewOID == zeroOIDHex {
				continue
			}
			h := plumbing.NewHash(c.NewOID)
			var startCommit plumbing.Hash
			hasStartCommit := false

			if strings.HasPrefix(c.RefName, "refs/heads/") {
				// Branches MUST point directly to commit objects (reject tags/trees/blobs).
				if _, err := combinedStore.EncodedObject(plumbing.CommitObject, h); err != nil {
					sigErrors[i] = "branch ref must target a commit object"
					continue
				}
				startCommit = h
				hasStartCommit = true
			} else if tag, err := object.GetTag(combinedStore, h); err == nil {
				// Annotated tag: verify raw tag signature, then peel to target commit.
				tagInfo := VerifyTagObjectSignature(ctx, combinedStore, h, s.KeyStore)
				if msg := checkSigner(tagInfo, "annotated tag"); msg != "" {
					sigErrors[i] = msg
					continue
				}
				curTag := tag
				for depth := 0; depth < 16 && curTag != nil; depth++ {
					if curTag.TargetType == plumbing.CommitObject {
						startCommit = curTag.Target
						hasStartCommit = true
						break
					}
					if curTag.TargetType == plumbing.TagObject {
						nextTag, err := object.GetTag(combinedStore, curTag.Target)
						if err != nil {
							sigErrors[i] = "failed to peel nested tag object"
							break
						}
						nextInfo := VerifyTagObjectSignature(ctx, combinedStore, curTag.Target, s.KeyStore)
						if msg := checkSigner(nextInfo, "nested annotated tag"); msg != "" {
							sigErrors[i] = msg
							break
						}
						curTag = nextTag
						continue
					}
					break
				}
				if sigErrors[i] != "" {
					continue
				}
			} else if _, err := combinedStore.EncodedObject(plumbing.CommitObject, h); err == nil {
				startCommit = h
				hasStartCommit = true
			} else {
				sigErrors[i] = "pushed object must be a signed commit or annotated tag"
				continue
			}

			if !hasStartCommit {
				continue
			}

			// Walk every newly pushed commit reachable from startCommit that is
			// not already present in existingStore (or equal to OldOID).
			oldHash := plumbing.NewHash(c.OldOID)
			queue := []plumbing.Hash{startCommit}
			visited := make(map[plumbing.Hash]struct{})
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				if _, seen := visited[cur]; seen {
					continue
				}
				visited[cur] = struct{}{}
				if c.OldOID != zeroOIDHex && cur == oldHash {
					continue
				}
				if existingStore.HasEncodedObject(cur) == nil {
					continue
				}
				commit, err := object.GetCommit(combinedStore, cur)
				if err != nil {
					sigErrors[i] = fmt.Sprintf("invalid commit %s", cur.String()[:8])
					break
				}
				info := VerifyCommitObjectSignature(ctx, combinedStore, cur, s.KeyStore)
				if msg := checkSigner(info, "commit "+cur.String()[:8]); msg != "" {
					sigErrors[i] = msg
					break
				}
				for _, parent := range commit.ParentHashes {
					if _, seen := visited[parent]; !seen {
						queue = append(queue, parent)
					}
				}
			}
		}
	}

	// Apply ref updates via OCI CAS on _refs.
	var results []refResult
	errAtomicAbort := errors.New("atomic abort")

	updatedState, updateErr := s.Store.UpdateState(ctx, ociRepo, displayName, func(st *RepoState) error {
		results = make([]refResult, len(cmds))
		anyFailed := false
		applied := false

		// Validate all commands against current _refs state first.
		for i, c := range cmds {
			results[i].RefName = c.RefName
			if err := validateRefName(c.RefName); err != nil {
				results[i].Err = err.Error()
				anyFailed = true
				continue
			}
			if msg := sigErrors[i]; msg != "" {
				results[i].Err = msg
				anyFailed = true
				continue
			}
			curOID := st.Refs[c.RefName]
			if curOID == "" {
				curOID = zeroOIDHex
			}
			if curOID != c.OldOID {
				results[i].Err = "non-fast-forward or stale ref"
				anyFailed = true
				continue
			}
			if c.NewOID == zeroOIDHex && c.RefName == st.Head {
				results[i].Err = "cannot delete default branch"
				anyFailed = true
				continue
			}
		}

		if caps["atomic"] && anyFailed {
			for i := range results {
				if results[i].Err == "" {
					results[i].Err = "atomic push failed"
				}
			}
			return errAtomicAbort
		}

		for i, c := range cmds {
			if results[i].Err != "" {
				continue
			}
			if c.NewOID == zeroOIDHex {
				delete(st.Refs, c.RefName)
			} else {
				st.Refs[c.RefName] = c.NewOID
			}
			applied = true
		}

		if !applied {
			return errAtomicAbort
		}

		if newPack != nil && !packDigestReferenced(st.Packs, newPack.PackDigest) {
			st.Packs = append(st.Packs, *newPack)
		}

		// Ensure HEAD points to an existing branch if the current HEAD is unborn.
		if st.Head == "" || st.Refs[st.Head] == "" {
			switch {
			case st.Refs["refs/heads/main"] != "":
				st.Head = "refs/heads/main"
			case st.Refs["refs/heads/master"] != "":
				st.Head = "refs/heads/master"
			default:
				for _, ref := range SortedRefNames(st.Refs) {
					if strings.HasPrefix(ref, "refs/heads/") {
						st.Head = ref
						break
					}
				}
			}
		}
		return nil
	})
	if updateErr != nil && !errors.Is(updateErr, errAtomicAbort) {
		return writeReport("", failAll(cmds, updateErr.Error()))
	}
	if updateErr == nil {
		packCommitted = true
	}

	if updatedState != nil {
		s.Store.MaybeCompact(ctx, ociRepo, updatedState)
		if s.OnPush != nil {
			user := pusher.DisplayName()
			for i, c := range cmds {
				if i < len(results) && results[i].Err == "" && c.NewOID != zeroOIDHex {
					s.OnPush(ctx, PushEvent{
						OCIRepo:     ociRepo,
						DisplayName: displayName,
						Ref:         c.RefName,
						OldOID:      c.OldOID,
						NewOID:      c.NewOID,
						User:        user,
					})
				}
			}
		}
		if caps["side-band-64k"] && strings.TrimSpace(baseURL) != "" {
			cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
			var hints strings.Builder
			for i, c := range cmds {
				if i >= len(results) || results[i].Err != "" {
					continue
				}
				if c.OldOID == zeroOIDHex && c.NewOID != zeroOIDHex && c.RefName != updatedState.Head {
					if branch, ok := strings.CutPrefix(c.RefName, "refs/heads/"); ok {
						fmt.Fprintf(&hints, "\nCreate a pull request for '%s' on Cairn by visiting:\n  %s/git/%s/-/prs/new?source=%s\n\n",
							branch, cleanBase, displayName, url.QueryEscape(branch))
					}
				}
			}
			if hints.Len() > 0 {
				sb := newSidebandWriter(w, sidebandProgress, maxSidebandData)
				_, _ = io.WriteString(sb, hints.String())
			}
		}
	}
	return writeReport("", results)
}

func failAll(cmds []refCommand, reason string) []refResult {
	out := make([]refResult, len(cmds))
	for i, c := range cmds {
		out[i] = refResult{RefName: c.RefName, Err: reason}
	}
	return out
}

func sanitizeStatusMsg(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func validateRefName(ref string) error {
	if len(ref) > 255 {
		return fmt.Errorf("invalid ref name %q", ref)
	}
	var tail string
	switch {
	case strings.HasPrefix(ref, "refs/heads/"):
		tail = strings.TrimPrefix(ref, "refs/heads/")
	case strings.HasPrefix(ref, "refs/tags/"):
		tail = strings.TrimPrefix(ref, "refs/tags/")
	default:
		return fmt.Errorf("invalid ref name %q", ref)
	}
	if tail == "" {
		return fmt.Errorf("invalid ref name %q", ref)
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") ||
		strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") || strings.HasSuffix(ref, ".lock") {
		return fmt.Errorf("invalid ref name %q", ref)
	}
	for _, comp := range strings.Split(tail, "/") {
		if comp == "" || strings.HasPrefix(comp, ".") || strings.HasSuffix(comp, ".lock") {
			return fmt.Errorf("invalid ref name %q", ref)
		}
	}
	for i := range len(ref) {
		c := ref[i]
		if c < 0x20 || c == 0x7f || c == ' ' || c == '~' || c == '^' || c == ':' || c == '?' || c == '*' || c == '[' || c == '\\' {
			return fmt.Errorf("invalid character in ref name %q", ref)
		}
	}
	return nil
}
