package proxy

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"strings"
)

const (
	maxMultipartParts      = 100
	maxMultipartFieldBytes = 1 << 20 // 1MiB per field/value inspected
	maxMultipartHeaderLen  = 8 * 1024
)

func extractMultipartForInspection(contentType string, body []byte, maxTotal int64) (string, error) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("invalid: %w", err)
	}
	boundary := params["boundary"]
	if boundary == "" {
		return "", fmt.Errorf("invalid: missing boundary")
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var out strings.Builder
	parts := 0
	var total int64
	for {
		if parts >= maxMultipartParts {
			return "", fmt.Errorf("too_large: too many multipart parts")
		}
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("invalid: %w", err)
		}
		parts++
		// cap header size roughly
		for k, vals := range p.Header {
			hlen := len(k)
			for _, v := range vals {
				hlen += len(v)
			}
			if hlen > maxMultipartHeaderLen {
				_ = p.Close()
				return "", fmt.Errorf("too_large: multipart header")
			}
		}
		name := p.FormName()
		filename := p.FileName()
		// read bounded content (inspect text fields; for files inspect filename + small prefix)
		limit := int64(maxMultipartFieldBytes)
		if remaining := maxTotal - total; remaining < limit {
			limit = remaining
		}
		if limit <= 0 {
			_ = p.Close()
			return "", fmt.Errorf("too_large: multipart total")
		}
		b, err := io.ReadAll(io.LimitReader(p, limit+1))
		_ = p.Close()
		if err != nil {
			return "", fmt.Errorf("invalid: %w", err)
		}
		if int64(len(b)) > limit {
			return "", fmt.Errorf("too_large: multipart part")
		}
		total += int64(len(b)) + int64(len(name)) + int64(len(filename))
		if total > maxTotal {
			return "", fmt.Errorf("too_large: multipart total")
		}
		// include name/filename/value in inspection text
		if name != "" {
			out.WriteString(name)
			out.WriteString("=")
		}
		if filename != "" {
			out.WriteString(filename)
			out.WriteString("\n")
		}
		// only include text-like content; binary gets filename only
		if isTextForInspection(b) {
			out.Write(b)
		}
		out.WriteString("\n")
	}
	return out.String(), nil
}

func isTextForInspection(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	n := len(b)
	if n > 512 {
		n = 512
	}
	for i := 0; i < n; i++ {
		c := b[i]
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}
