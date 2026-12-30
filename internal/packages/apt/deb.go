package apt

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

const (
	arMagic            = "!<arch>\n"
	arHeaderSize       = 60
	maxControlTarBytes = 16 << 20 // 16 MiB cap on control.tar.*
	maxControlBytes    = 1 << 20  // 1 MiB cap on control / .dsc file
)

var (
	validDebPackageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	validDebVersionRe = regexp.MustCompile(`^[0-9][A-Za-z0-9.+:~-]*$`)
	validDebArchRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	validDistCompRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// ControlField preserves field name + value order from a Debian RFC-822 stanza.
type ControlField struct {
	Key   string `json:"k"`
	Value string `json:"v"`
}

// DebControl holds parsed metadata extracted from a .deb archive's control file.
type DebControl struct {
	Package      string         `json:"package"`
	Version      string         `json:"version"`
	Architecture string         `json:"architecture"`
	Maintainer   string         `json:"maintainer,omitempty"`
	Section      string         `json:"section,omitempty"`
	Priority     string         `json:"priority,omitempty"`
	Description  string         `json:"description,omitempty"`
	Depends      string         `json:"depends,omitempty"`
	Source       string         `json:"source,omitempty"`
	Fields       []ControlField `json:"fields"`
}

// DSCFileRef describes one source file entry referenced inside a .dsc file.
type DSCFileRef struct {
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256,omitempty"`
	SHA1     string `json:"sha1,omitempty"`
	MD5      string `json:"md5,omitempty"`
}

// DSCControl holds parsed metadata extracted from a Debian .dsc source control file.
type DSCControl struct {
	Source       string         `json:"source"`
	Version      string         `json:"version"`
	Binary       string         `json:"binary,omitempty"`
	Architecture string         `json:"architecture,omitempty"`
	Maintainer   string         `json:"maintainer,omitempty"`
	Format       string         `json:"format,omitempty"`
	Files        []DSCFileRef   `json:"files"`
	Fields       []ControlField `json:"fields"`
}

// ParseDebFromReaderAt parses a .deb Unix ar archive directly via io.ReaderAt
// (such as packages.BlobReaderAt) without copying the archive to /tmp,
// locating control.tar{,.gz,.xz,.zst} and extracting its control stanza.
func ParseDebFromReaderAt(ra io.ReaderAt, totalSize int64) (*DebControl, error) {
	if totalSize < int64(len(arMagic)) {
		return nil, errors.New("deb archive too small")
	}
	var magic [8]byte
	if _, err := ra.ReadAt(magic[:], 0); err != nil {
		return nil, fmt.Errorf("read deb magic: %w", err)
	}
	if string(magic[:]) != arMagic {
		return nil, errors.New("invalid deb archive: missing ar magic header")
	}

	off := int64(len(arMagic))
	var hdr [arHeaderSize]byte
	for off+arHeaderSize <= totalSize {
		if _, err := ra.ReadAt(hdr[:], off); err != nil {
			return nil, fmt.Errorf("read ar member header: %w", err)
		}
		if hdr[58] != '`' || hdr[59] != '\n' {
			return nil, errors.New("invalid deb archive: corrupt ar member header")
		}
		rawName := strings.TrimSpace(string(hdr[0:16]))
		name := strings.TrimSuffix(rawName, "/")
		sizeStr := strings.TrimSpace(string(hdr[48:58]))
		memberSize, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || memberSize < 0 || off+arHeaderSize+memberSize > totalSize {
			return nil, fmt.Errorf("invalid ar member %q size %q", name, sizeStr)
		}

		dataOff := off + arHeaderSize
		switch name {
		case "control.tar", "control.tar.gz", "control.tar.xz", "control.tar.zst":
			if memberSize > maxControlTarBytes {
				return nil, fmt.Errorf("control archive %q exceeds %d bytes", name, maxControlTarBytes)
			}
			sr := io.NewSectionReader(ra, dataOff, memberSize)
			controlBytes, err := readControlFromTar(name, sr)
			if err != nil {
				return nil, err
			}
			return ParseDebControl(controlBytes)
		}

		off = dataOff + memberSize
		if off%2 == 1 {
			off++ // ar members are 2-byte aligned
		}
	}
	return nil, errors.New("invalid deb archive: missing control.tar member")
}

func readControlFromTar(memberName string, r io.Reader) ([]byte, error) {
	var tarStream io.Reader
	var closeFn func()
	switch memberName {
	case "control.tar":
		tarStream = r
		closeFn = func() {}
	case "control.tar.gz":
		gr, err := gzip.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open control.tar.gz: %w", err)
		}
		tarStream = gr
		closeFn = func() { _ = gr.Close() }
	case "control.tar.xz":
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, fmt.Errorf("open control.tar.xz: %w", err)
		}
		tarStream = xr
		closeFn = func() {}
	case "control.tar.zst":
		zr, err := zstd.NewReader(r,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxMemory(64<<20),
		)
		if err != nil {
			return nil, fmt.Errorf("open control.tar.zst: %w", err)
		}
		tarStream = zr
		closeFn = zr.Close
	default:
		return nil, fmt.Errorf("unsupported control archive %q", memberName)
	}
	defer closeFn()

	tr := tar.NewReader(io.LimitReader(tarStream, maxControlTarBytes))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", memberName, err)
		}
		clean := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if clean == "control" {
			data, err := io.ReadAll(io.LimitReader(tr, maxControlBytes+1))
			if err != nil {
				return nil, fmt.Errorf("read control file: %w", err)
			}
			if len(data) > maxControlBytes {
				return nil, errors.New("control file exceeds maximum size")
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("control file not found inside %s", memberName)
}

// ParseDebControl parses a Debian binary package control file.
func ParseDebControl(raw []byte) (*DebControl, error) {
	fields, err := parseRFC822Stanza(raw)
	if err != nil {
		return nil, err
	}
	dc := &DebControl{Fields: fields}
	for _, f := range fields {
		switch strings.ToLower(f.Key) {
		case "package":
			dc.Package = strings.TrimSpace(f.Value)
		case "version":
			dc.Version = strings.TrimSpace(f.Value)
		case "architecture":
			dc.Architecture = strings.TrimSpace(f.Value)
		case "maintainer":
			dc.Maintainer = strings.TrimSpace(f.Value)
		case "section":
			dc.Section = strings.TrimSpace(f.Value)
		case "priority":
			dc.Priority = strings.TrimSpace(f.Value)
		case "description":
			dc.Description = strings.TrimSpace(f.Value)
		case "depends":
			dc.Depends = strings.TrimSpace(f.Value)
		case "source":
			dc.Source = strings.TrimSpace(f.Value)
		}
	}
	if !validDebPackageRe.MatchString(dc.Package) {
		return nil, fmt.Errorf("invalid Debian Package name %q", dc.Package)
	}
	if !validDebVersionRe.MatchString(dc.Version) {
		return nil, fmt.Errorf("invalid Debian Version %q", dc.Version)
	}
	if !validDebArchRe.MatchString(dc.Architecture) {
		return nil, fmt.Errorf("invalid Debian Architecture %q", dc.Architecture)
	}
	return dc, nil
}

// ParseDSC parses a Debian .dsc source control file (plain or PGP-clearsigned).
func ParseDSC(raw []byte) (*DSCControl, error) {
	if len(raw) > maxControlBytes {
		return nil, errors.New("dsc file exceeds maximum size")
	}
	body := raw
	if bytes.Contains(raw, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) {
		block, _ := clearsign.Decode(raw)
		if block == nil {
			return nil, errors.New("invalid PGP clearsigned .dsc file")
		}
		body = block.Plaintext
	}

	fields, err := parseRFC822Stanza(body)
	if err != nil {
		return nil, err
	}

	dsc := &DSCControl{Fields: fields}
	filesByName := make(map[string]*DSCFileRef)
	var fileOrder []string

	addChecksumLine := func(kind, line string) error {
		parts := strings.Fields(line)
		if len(parts) != 3 {
			return fmt.Errorf("invalid %s entry %q", kind, line)
		}
		hashHex := strings.ToLower(parts[0])
		sz, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || sz < 0 {
			return fmt.Errorf("invalid %s file size %q", kind, parts[1])
		}
		fname := parts[2]
		if err := validatePoolFilename(fname); err != nil {
			return err
		}
		ref, exists := filesByName[fname]
		if !exists {
			ref = &DSCFileRef{Filename: fname, Size: sz}
			filesByName[fname] = ref
			fileOrder = append(fileOrder, fname)
		} else if ref.Size != sz {
			return fmt.Errorf("mismatched size for %q across checksum sections", fname)
		}
		switch kind {
		case "sha256":
			ref.SHA256 = hashHex
		case "sha1":
			ref.SHA1 = hashHex
		case "md5":
			ref.MD5 = hashHex
		}
		return nil
	}

	for _, f := range fields {
		switch strings.ToLower(f.Key) {
		case "source":
			dsc.Source = strings.TrimSpace(f.Value)
		case "version":
			dsc.Version = strings.TrimSpace(f.Value)
		case "binary":
			dsc.Binary = strings.TrimSpace(f.Value)
		case "architecture":
			dsc.Architecture = strings.TrimSpace(f.Value)
		case "maintainer":
			dsc.Maintainer = strings.TrimSpace(f.Value)
		case "format":
			dsc.Format = strings.TrimSpace(f.Value)
		case "checksums-sha256":
			for _, ln := range strings.Split(f.Value, "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				if err := addChecksumLine("sha256", ln); err != nil {
					return nil, err
				}
			}
		case "checksums-sha1":
			for _, ln := range strings.Split(f.Value, "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				if err := addChecksumLine("sha1", ln); err != nil {
					return nil, err
				}
			}
		case "files":
			for _, ln := range strings.Split(f.Value, "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				if err := addChecksumLine("md5", ln); err != nil {
					return nil, err
				}
			}
		}
	}

	if !validDebPackageRe.MatchString(dsc.Source) {
		return nil, fmt.Errorf("invalid Debian Source package name %q", dsc.Source)
	}
	if !validDebVersionRe.MatchString(dsc.Version) {
		return nil, fmt.Errorf("invalid Debian Source Version %q", dsc.Version)
	}
	if len(fileOrder) == 0 {
		return nil, errors.New("dsc file lists no source files")
	}
	for _, name := range fileOrder {
		dsc.Files = append(dsc.Files, *filesByName[name])
	}
	return dsc, nil
}

func parseRFC822Stanza(raw []byte) ([]ControlField, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), maxControlBytes)
	var fields []ControlField
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			if len(fields) > 0 {
				break // stop after first stanza
			}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(fields) == 0 {
				return nil, errors.New("malformed control file: continuation line without field")
			}
			fields[len(fields)-1].Value += "\n" + line
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("malformed control line %q", line)
		}
		fields = append(fields, ControlField{
			Key:   strings.TrimSpace(k),
			Value: strings.TrimLeft(v, " \t"),
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(fields) == 0 {
		return nil, errors.New("empty Debian control stanza")
	}
	return fields, nil
}

func validateDistOrComponent(s string) error {
	if !validDistCompRe.MatchString(s) {
		return fmt.Errorf("invalid distribution/component name %q", s)
	}
	return nil
}

func validatePoolFilename(name string) error {
	if name == "" || strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return fmt.Errorf("invalid Debian filename %q", name)
	}
	return nil
}

// poolPrefix returns Debian's canonical pool directory prefix for a package
// name ("libfoo" -> "libf", "foo" -> "f").
func poolPrefix(pkgName string) string {
	if strings.HasPrefix(pkgName, "lib") && len(pkgName) >= 4 {
		return pkgName[:4]
	}
	return pkgName[:1]
}
