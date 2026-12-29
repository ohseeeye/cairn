package npm

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/ohseeeye/cairn/internal/packages"
	"github.com/ohseeeye/oci"
)

type streamedAttachment struct {
	ContentType string
	Length      int64
	Blob        packages.StreamedBlob
	HasData     bool
}

type streamedPublishPayload struct {
	Name        string
	Description string
	Readme      string
	DistTags    map[string]string
	Versions    map[string]map[string]any
	Attachments map[string]streamedAttachment
}

var (
	errInvalidJSON   = errors.New("invalid JSON publish payload")
	errInvalidBase64 = errors.New("invalid base64 attachment")
	errBodyTooLarge  = errors.New("publish payload exceeds maximum size")
)

// parseAndStreamPublishPayload parses an npm PUT publish JSON document in a
// streaming pass so `_attachments.<file>.data` base64 tarballs are decoded and
// streamed directly into the OCI blob store without buffering tarballs in RAM.
func parseAndStreamPublishPayload(ctx context.Context, reg oci.Registry, repo string, body io.Reader, maxBodyBytes, maxTgzBytes int64) (*streamedPublishPayload, error) {
	lr := &limitTrackingReader{r: body, max: maxBodyBytes}
	br := bufio.NewReaderSize(lr, 64<<10)

	if err := expectByte(br, '{'); err != nil {
		return nil, mapLimitErr(lr, errInvalidJSON)
	}

	payload := &streamedPublishPayload{
		Attachments: make(map[string]streamedAttachment),
	}
	first := true
	for {
		b, err := peekNonSpace(br)
		if err != nil {
			return nil, mapLimitErr(lr, errInvalidJSON)
		}
		if b == '}' {
			_, _ = br.ReadByte()
			break
		}
		if !first {
			if err := expectByte(br, ','); err != nil {
				return nil, mapLimitErr(lr, errInvalidJSON)
			}
		}
		first = false

		key, err := readJSONString(br, 64<<10)
		if err != nil {
			return nil, mapLimitErr(lr, errInvalidJSON)
		}
		if err := expectByte(br, ':'); err != nil {
			return nil, mapLimitErr(lr, errInvalidJSON)
		}

		switch key {
		case "name":
			if err := decodeSmallValue(br, &payload.Name); err != nil {
				return nil, mapLimitErr(lr, errInvalidJSON)
			}
		case "description":
			if err := decodeSmallValue(br, &payload.Description); err != nil {
				return nil, mapLimitErr(lr, errInvalidJSON)
			}
		case "readme":
			if err := decodeSmallValue(br, &payload.Readme); err != nil {
				return nil, mapLimitErr(lr, errInvalidJSON)
			}
		case "dist-tags":
			if err := decodeSmallValue(br, &payload.DistTags); err != nil {
				return nil, mapLimitErr(lr, errInvalidJSON)
			}
		case "versions":
			if err := decodeSmallValue(br, &payload.Versions); err != nil {
				return nil, mapLimitErr(lr, errInvalidJSON)
			}
		case "_attachments":
			if err := parseAttachmentsObject(ctx, reg, repo, br, maxTgzBytes, payload.Attachments); err != nil {
				return nil, mapLimitErr(lr, err)
			}
		default:
			if err := skipJSONValue(br); err != nil {
				return nil, mapLimitErr(lr, errInvalidJSON)
			}
		}
	}

	if lr.exceeded {
		return nil, errBodyTooLarge
	}
	return payload, nil
}

func parseAttachmentsObject(ctx context.Context, reg oci.Registry, repo string, br *bufio.Reader, maxTgzBytes int64, dst map[string]streamedAttachment) error {
	b, err := peekNonSpace(br)
	if err != nil {
		return errInvalidJSON
	}
	if b == 'n' { // null
		return skipJSONValue(br)
	}
	if err := expectByte(br, '{'); err != nil {
		return errInvalidJSON
	}
	first := true
	for {
		b, err := peekNonSpace(br)
		if err != nil {
			return errInvalidJSON
		}
		if b == '}' {
			_, _ = br.ReadByte()
			return nil
		}
		if !first {
			if err := expectByte(br, ','); err != nil {
				return errInvalidJSON
			}
		}
		first = false

		attName, err := readJSONString(br, 64<<10)
		if err != nil {
			return errInvalidJSON
		}
		if err := expectByte(br, ':'); err != nil {
			return errInvalidJSON
		}
		att, err := parseOneAttachment(ctx, reg, repo, br, maxTgzBytes)
		if err != nil {
			return err
		}
		dst[attName] = att
	}
}

func parseOneAttachment(ctx context.Context, reg oci.Registry, repo string, br *bufio.Reader, maxTgzBytes int64) (streamedAttachment, error) {
	if err := expectByte(br, '{'); err != nil {
		return streamedAttachment{}, errInvalidJSON
	}
	var att streamedAttachment
	first := true
	for {
		b, err := peekNonSpace(br)
		if err != nil {
			return streamedAttachment{}, errInvalidJSON
		}
		if b == '}' {
			_, _ = br.ReadByte()
			return att, nil
		}
		if !first {
			if err := expectByte(br, ','); err != nil {
				return streamedAttachment{}, errInvalidJSON
			}
		}
		first = false

		key, err := readJSONString(br, 64<<10)
		if err != nil {
			return streamedAttachment{}, errInvalidJSON
		}
		if err := expectByte(br, ':'); err != nil {
			return streamedAttachment{}, errInvalidJSON
		}
		switch key {
		case "content_type":
			if err := decodeSmallValue(br, &att.ContentType); err != nil {
				return streamedAttachment{}, errInvalidJSON
			}
		case "length":
			if err := decodeSmallValue(br, &att.Length); err != nil {
				return streamedAttachment{}, errInvalidJSON
			}
		case "data":
			if err := expectByte(br, '"'); err != nil {
				return streamedAttachment{}, errInvalidJSON
			}
			strReader := &jsonBase64StringReader{br: br}
			b64Reader := base64.NewDecoder(base64.StdEncoding, strReader)
			streamed, err := packages.StreamBlob(ctx, reg, repo, b64Reader, packages.StreamOptions{
				MaxBytes:      maxTgzBytes,
				MediaType:     MediaTypeTarball,
				ComputeSHA1:   true,
				ComputeSHA512: true,
			})
			if err != nil {
				var corrupt base64.CorruptInputError
				if errors.As(err, &corrupt) || errors.Is(err, errInvalidBase64) {
					return streamedAttachment{}, errInvalidBase64
				}
				return streamedAttachment{}, err
			}
			if !strReader.closed {
				return streamedAttachment{}, errInvalidBase64
			}
			att.Blob = streamed
			att.HasData = true
		default:
			if err := skipJSONValue(br); err != nil {
				return streamedAttachment{}, errInvalidJSON
			}
		}
	}
}

// jsonBase64StringReader reads the raw contents of a JSON string (after the
// opening '"') up to the closing '"', unescaping `\/` and ignoring whitespace.
type jsonBase64StringReader struct {
	br     *bufio.Reader
	closed bool
}

func (r *jsonBase64StringReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) {
		b, err := r.br.ReadByte()
		if err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, errInvalidBase64
		}
		if b == '"' {
			r.closed = true
			if n > 0 {
				return n, nil
			}
			return 0, io.EOF
		}
		if b == '\\' {
			esc, err := r.br.ReadByte()
			if err != nil {
				return n, errInvalidBase64
			}
			switch esc {
			case '/', '\\', '"':
				b = esc
			case 'n', 'r', 't':
				continue
			default:
				return n, errInvalidBase64
			}
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		p[n] = b
		n++
	}
	return n, nil
}

type limitTrackingReader struct {
	r        io.Reader
	max      int64
	read     int64
	exceeded bool
}

func (l *limitTrackingReader) Read(p []byte) (int, error) {
	if l.read > l.max {
		l.exceeded = true
		return 0, errBodyTooLarge
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.max {
		l.exceeded = true
		return n, errBodyTooLarge
	}
	return n, err
}

func mapLimitErr(lr *limitTrackingReader, err error) error {
	if lr.exceeded || errors.Is(err, errBodyTooLarge) {
		return errBodyTooLarge
	}
	return err
}

func peekNonSpace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		_ = br.UnreadByte()
		return b, nil
	}
}

func expectByte(br *bufio.Reader, want byte) error {
	b, err := peekNonSpace(br)
	if err != nil {
		return err
	}
	if b != want {
		return fmt.Errorf("expected %q, got %q", want, b)
	}
	_, _ = br.ReadByte()
	return nil
}

func readJSONString(br *bufio.Reader, maxLen int) (string, error) {
	raw, err := readRawJSONString(br, maxLen)
	if err != nil {
		return "", err
	}
	var out string
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", err
	}
	return out, nil
}

func readRawJSONString(br *bufio.Reader, maxLen int) ([]byte, error) {
	if err := expectByte(br, '"'); err != nil {
		return nil, err
	}
	buf := []byte{'"'}
	escaped := false
	for {
		b, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		buf = append(buf, b)
		if len(buf) > maxLen {
			return nil, errBodyTooLarge
		}
		if escaped {
			escaped = false
			continue
		}
		if b == '\\' {
			escaped = true
			continue
		}
		if b == '"' {
			return buf, nil
		}
	}
}

// decodeSmallValue reads a complete JSON value from br without over-reading
// past the end of the value into json.Decoder's internal buffer.
func decodeSmallValue(br *bufio.Reader, dst any) error {
	raw, err := readRawJSONValue(br, maxPackumentBytes)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func skipJSONValue(br *bufio.Reader) error {
	_, err := readRawJSONValue(br, maxPackumentBytes)
	return err
}

func readRawJSONValue(br *bufio.Reader, maxLen int) ([]byte, error) {
	b, err := peekNonSpace(br)
	if err != nil {
		return nil, err
	}
	switch b {
	case '"':
		return readRawJSONString(br, maxLen)
	case '{', '[':
		openB, closeB := b, byte('}')
		if b == '[' {
			closeB = ']'
		}
		_, _ = br.ReadByte()
		buf := []byte{openB}
		depth := 1
		inStr := false
		escaped := false
		for depth > 0 {
			c, err := br.ReadByte()
			if err != nil {
				return nil, err
			}
			buf = append(buf, c)
			if len(buf) > maxLen {
				return nil, errBodyTooLarge
			}
			if inStr {
				if escaped {
					escaped = false
				} else if c == '\\' {
					escaped = true
				} else if c == '"' {
					inStr = false
				}
				continue
			}
			switch c {
			case '"':
				inStr = true
			case openB:
				depth++
			case closeB:
				depth--
			}
		}
		return buf, nil
	default:
		// Literal (true, false, null) or number: read until delimiter.
		var buf []byte
		for {
			c, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) && len(buf) > 0 {
					return buf, nil
				}
				return nil, err
			}
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				_ = br.UnreadByte()
				return buf, nil
			}
			buf = append(buf, c)
			if len(buf) > 128 {
				return nil, errInvalidJSON
			}
		}
	}
}
