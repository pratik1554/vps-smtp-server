// Package mimeutil walks a MIME message and returns its decoded leaf parts.
package mimeutil

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
)

const (
	maxPartBytes = 30 << 20
	maxDepth     = 8
)

// Part is one decoded leaf part of a message.
type Part struct {
	ContentType string
	Filename    string
	Data        []byte
}

// Walk returns every leaf part of a message, decoding transfer encodings.
// Malformed sub-parts are skipped rather than failing the whole message: an
// intake message from a broken sender must still be stored.
func Walk(raw []byte) ([]Part, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	return walk(mail.Header(msg.Header), msg.Body, 0)
}

func walk(h mail.Header, body io.Reader, depth int) ([]Part, error) {
	if depth > maxDepth {
		return nil, nil
	}

	mediaType, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		mediaType = "text/plain"
		params = map[string]string{}
	}
	mediaType = strings.ToLower(mediaType)

	switch {
	case strings.HasPrefix(mediaType, "multipart/"):
		boundary := params["boundary"]
		if boundary == "" {
			return nil, errors.New("multipart part without boundary")
		}
		reader := multipart.NewReader(body, boundary)
		var out []Part
		for {
			part, err := reader.NextPart()
			if err != nil {
				break
			}
			sub, err := walk(mail.Header(part.Header), part, depth+1)
			if err != nil {
				continue
			}
			out = append(out, sub...)
		}
		return out, nil

	case mediaType == "message/rfc822":
		data, err := decode(h, body)
		if err != nil {
			return nil, err
		}
		msg, err := mail.ReadMessage(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		return walk(mail.Header(msg.Header), msg.Body, depth+1)

	default:
		data, err := decode(h, body)
		if err != nil {
			return nil, err
		}
		name := params["name"]
		if disp := h.Get("Content-Disposition"); disp != "" {
			if _, dispParams, err := mime.ParseMediaType(disp); err == nil {
				if v := dispParams["filename"]; v != "" {
					name = v
				}
			}
		}
		return []Part{{ContentType: mediaType, Filename: name, Data: data}}, nil
	}
}

func decode(h mail.Header, r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPartBytes))
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		clean := strings.Map(func(r rune) rune {
			switch r {
			case '\n', '\r', ' ', '\t':
				return -1
			}
			return r
		}, string(data))
		return base64.StdEncoding.DecodeString(clean)
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data)))
		if err != nil {
			return nil, err
		}
		return out, nil
	default:
		return data, nil
	}
}
