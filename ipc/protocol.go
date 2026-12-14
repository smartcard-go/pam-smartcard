// Package ipc implements the length-prefixed binary TLV protocol spoken
// between the thin C PAM module (pam_smartcard.so) and pam-smartcardd over a
// hardened Unix domain socket.
//
// Wire framing (all integers big-endian):
//
//	+---------+----------+-----------------+--------------------+
//	| Ver (1) | Type (1) | PayloadLen (4)  | TLV Payload ...    |
//	+---------+----------+-----------------+--------------------+
//
// Each TLV field inside the payload is:
//
//	+---------+------------+--------------------+
//	| Tag (1) | ValLen (2) | Value (ValLen B)   |
//	+---------+------------+--------------------+
//
// The protocol uses canonical platform-independent status and prompt-style
// codes on the wire so Linux-PAM and macOS OpenPAM never disagree on numeric
// PAM_* constant values.
package ipc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// ProtocolVersion is the current wire protocol version byte.
	ProtocolVersion byte = 0x01

	// HeaderSize is the fixed size of a frame header in bytes (1+1+4).
	HeaderSize = 6

	// MaxPayloadSize bounds every incoming and outgoing frame payload.
	MaxPayloadSize = 64 * 1024
)

// MessageType identifies the kind of protocol frame.
type MessageType byte

const (
	MsgAuthBegin   MessageType = 0x01 // C PAM shim -> Go daemon
	MsgPrompt      MessageType = 0x02 // Go daemon  -> C PAM shim
	MsgPromptReply MessageType = 0x03 // C PAM shim -> Go daemon
	MsgAuthResult  MessageType = 0x04 // Go daemon  -> C PAM shim
)

// TLV field tags.
const (
	TagUsername    byte = 0x01
	TagService     byte = 0x02
	TagRHost       byte = 0x03
	TagTTY         byte = 0x04
	TagMode        byte = 0x05
	TagFlags       byte = 0x06
	TagDevice      byte = 0x07
	TagSlot        byte = 0x08
	TagPromptStyle byte = 0x10
	TagPromptText  byte = 0x11
	TagPromptReply byte = 0x12
	TagPromptError byte = 0x13
	TagStatus      byte = 0x20
	TagMessage     byte = 0x21
)

// AuthFlags is a bitmask of boolean PAM module options passed in AuthBegin.
type AuthFlags uint32

const (
	FlagPINRequired AuthFlags = 1 << 0
	FlagNoUserOK    AuthFlags = 1 << 1
	FlagCue         AuthFlags = 1 << 2
	FlagDebug       AuthFlags = 1 << 3
	FlagNoInteract  AuthFlags = 1 << 4
)

// PromptStyle is a platform-independent PAM conversation message style.
type PromptStyle byte

const (
	PromptEchoOff  PromptStyle = 1 // PAM_PROMPT_ECHO_OFF (e.g. PIN entry)
	PromptEchoOn   PromptStyle = 2 // PAM_PROMPT_ECHO_ON
	PromptErrorMsg PromptStyle = 3 // PAM_ERROR_MSG
	PromptTextInfo PromptStyle = 4 // PAM_TEXT_INFO (e.g. "Touch your security key...")
)

// Status is a platform-independent PAM return code.
type Status uint32

const (
	StatusSuccess          Status = 0 // PAM_SUCCESS
	StatusAuthErr          Status = 1 // PAM_AUTH_ERR
	StatusUserUnknown      Status = 2 // PAM_USER_UNKNOWN
	StatusIgnore           Status = 3 // PAM_IGNORE
	StatusAuthInfoUnavail  Status = 4 // PAM_AUTHINFO_UNAVAIL
	StatusCredInsufficient Status = 5 // PAM_CRED_INSUFFICIENT
	StatusMaxTries         Status = 6 // PAM_MAXTRIES
	StatusAbort            Status = 7 // PAM_ABORT
	StatusServiceErr       Status = 8 // PAM_SERVICE_ERR
)

// String returns the canonical PAM name for s.
func (s Status) String() string {
	switch s {
	case StatusSuccess:
		return "PAM_SUCCESS"
	case StatusAuthErr:
		return "PAM_AUTH_ERR"
	case StatusUserUnknown:
		return "PAM_USER_UNKNOWN"
	case StatusIgnore:
		return "PAM_IGNORE"
	case StatusAuthInfoUnavail:
		return "PAM_AUTHINFO_UNAVAIL"
	case StatusCredInsufficient:
		return "PAM_CRED_INSUFFICIENT"
	case StatusMaxTries:
		return "PAM_MAXTRIES"
	case StatusAbort:
		return "PAM_ABORT"
	case StatusServiceErr:
		return "PAM_SERVICE_ERR"
	default:
		return fmt.Sprintf("Status(%d)", uint32(s))
	}
}

// Frame is a decoded raw wire frame.
type Frame struct {
	Type    MessageType
	Payload []byte
}

// AuthBegin initiates a PAM authentication request from pam_smartcard.so.
type AuthBegin struct {
	Username string
	Service  string
	RHost    string
	TTY      string
	Mode     string
	Flags    AuthFlags
	Device   string
	Slot     string
}

// Prompt asks pam_smartcard.so to invoke the PAM host's pam_conv callback.
type Prompt struct {
	Style PromptStyle
	Text  string
}

// PromptReply carries the user's response from pam_conv back to the daemon.
// Response is a mutable byte slice so sensitive values (PINs) can be wiped
// promptly via clear(r.Response).
type PromptReply struct {
	Response []byte
	ErrCode  uint32 // 0 on success; non-zero on pam_conv error
}

// Wipe zeroes sensitive reply bytes in place.
func (r *PromptReply) Wipe() {
	if r != nil && len(r.Response) > 0 {
		clear(r.Response)
		r.Response = nil
	}
}

// AuthResult terminates an authentication exchange with a PAM status code.
type AuthResult struct {
	Status  Status
	Message string
}

// WriteFrame writes a single framed message to w.
func WriteFrame(w io.Writer, typ MessageType, payload []byte) error {
	if len(payload) > MaxPayloadSize {
		return fmt.Errorf("ipc: payload size %d exceeds maximum %d", len(payload), MaxPayloadSize)
	}
	var hdr [HeaderSize]byte
	hdr[0] = ProtocolVersion
	hdr[1] = byte(typ)
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("ipc: write frame header: %w", err)
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return fmt.Errorf("ipc: write frame payload: %w", err)
		}
	}
	return nil
}

// ReadFrame reads and validates a single framed message from r.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if hdr[0] != ProtocolVersion {
		return Frame{}, fmt.Errorf("ipc: unsupported protocol version 0x%02x", hdr[0])
	}
	length := binary.BigEndian.Uint32(hdr[2:6])
	if length > MaxPayloadSize {
		return Frame{}, fmt.Errorf("ipc: frame payload length %d exceeds maximum %d", length, MaxPayloadSize)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			clear(payload)
			return Frame{}, err
		}
	}
	return Frame{
		Type:    MessageType(hdr[1]),
		Payload: payload,
	}, nil
}

func appendTLVBytes(dst []byte, tag byte, val []byte) ([]byte, error) {
	if len(val) > 0xFFFF {
		return nil, fmt.Errorf("ipc: TLV 0x%02x value too large (%d bytes)", tag, len(val))
	}
	dst = append(dst, tag, byte(len(val)>>8), byte(len(val)))
	return append(dst, val...), nil
}

func appendTLVString(dst []byte, tag byte, val string) ([]byte, error) {
	if val == "" {
		return dst, nil
	}
	return appendTLVBytes(dst, tag, []byte(val))
}

func appendTLVUint32(dst []byte, tag byte, val uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], val)
	dst = append(dst, tag, 0, 4)
	return append(dst, b[:]...)
}

func appendTLVByte(dst []byte, tag byte, val byte) []byte {
	return append(dst, tag, 0, 1, val)
}

func parseTLVs(payload []byte, fn func(tag byte, val []byte) error) error {
	i := 0
	for i < len(payload) {
		if i+3 > len(payload) {
			return errors.New("ipc: truncated TLV header")
		}
		tag := payload[i]
		n := int(binary.BigEndian.Uint16(payload[i+1 : i+3]))
		i += 3
		if i+n > len(payload) {
			return fmt.Errorf("ipc: truncated TLV 0x%02x value (want %d, have %d)", tag, n, len(payload)-i)
		}
		if err := fn(tag, payload[i:i+n]); err != nil {
			return err
		}
		i += n
	}
	return nil
}

// EncodeAuthBegin encodes req into a TLV payload.
func EncodeAuthBegin(req AuthBegin) ([]byte, error) {
	var (
		buf []byte
		err error
	)
	if buf, err = appendTLVString(buf, TagUsername, req.Username); err != nil {
		return nil, err
	}
	if buf, err = appendTLVString(buf, TagService, req.Service); err != nil {
		return nil, err
	}
	if buf, err = appendTLVString(buf, TagRHost, req.RHost); err != nil {
		return nil, err
	}
	if buf, err = appendTLVString(buf, TagTTY, req.TTY); err != nil {
		return nil, err
	}
	if buf, err = appendTLVString(buf, TagMode, req.Mode); err != nil {
		return nil, err
	}
	if req.Flags != 0 {
		buf = appendTLVUint32(buf, TagFlags, uint32(req.Flags))
	}
	if buf, err = appendTLVString(buf, TagDevice, req.Device); err != nil {
		return nil, err
	}
	if buf, err = appendTLVString(buf, TagSlot, req.Slot); err != nil {
		return nil, err
	}
	return buf, nil
}

// DecodeAuthBegin decodes a MsgAuthBegin TLV payload.
func DecodeAuthBegin(payload []byte) (AuthBegin, error) {
	var req AuthBegin
	err := parseTLVs(payload, func(tag byte, val []byte) error {
		switch tag {
		case TagUsername:
			req.Username = string(val)
		case TagService:
			req.Service = string(val)
		case TagRHost:
			req.RHost = string(val)
		case TagTTY:
			req.TTY = string(val)
		case TagMode:
			req.Mode = string(val)
		case TagFlags:
			if len(val) != 4 {
				return fmt.Errorf("ipc: invalid flags length %d", len(val))
			}
			req.Flags = AuthFlags(binary.BigEndian.Uint32(val))
		case TagDevice:
			req.Device = string(val)
		case TagSlot:
			req.Slot = string(val)
		}
		return nil
	})
	return req, err
}

// EncodePrompt encodes p into a TLV payload.
func EncodePrompt(p Prompt) ([]byte, error) {
	var buf []byte
	buf = appendTLVByte(buf, TagPromptStyle, byte(p.Style))
	return appendTLVString(buf, TagPromptText, p.Text)
}

// DecodePrompt decodes a MsgPrompt TLV payload.
func DecodePrompt(payload []byte) (Prompt, error) {
	var p Prompt
	err := parseTLVs(payload, func(tag byte, val []byte) error {
		switch tag {
		case TagPromptStyle:
			if len(val) != 1 {
				return fmt.Errorf("ipc: invalid prompt style length %d", len(val))
			}
			p.Style = PromptStyle(val[0])
		case TagPromptText:
			p.Text = string(val)
		}
		return nil
	})
	if err != nil {
		return Prompt{}, err
	}
	if p.Style < PromptEchoOff || p.Style > PromptTextInfo {
		return Prompt{}, fmt.Errorf("ipc: invalid prompt style %d", p.Style)
	}
	return p, nil
}

// EncodePromptReply encodes r into a TLV payload.
func EncodePromptReply(r PromptReply) ([]byte, error) {
	var (
		buf []byte
		err error
	)
	if len(r.Response) > 0 {
		if buf, err = appendTLVBytes(buf, TagPromptReply, r.Response); err != nil {
			return nil, err
		}
	}
	if r.ErrCode != 0 {
		buf = appendTLVUint32(buf, TagPromptError, r.ErrCode)
	}
	return buf, nil
}

// DecodePromptReply decodes a MsgPromptReply TLV payload.
// The returned Response slice is freshly allocated so the caller can wipe
// payload immediately after decoding.
func DecodePromptReply(payload []byte) (PromptReply, error) {
	var r PromptReply
	err := parseTLVs(payload, func(tag byte, val []byte) error {
		switch tag {
		case TagPromptReply:
			r.Response = append([]byte(nil), val...)
		case TagPromptError:
			if len(val) != 4 {
				return fmt.Errorf("ipc: invalid prompt error length %d", len(val))
			}
			r.ErrCode = binary.BigEndian.Uint32(val)
		}
		return nil
	})
	if err != nil {
		r.Wipe()
		return PromptReply{}, err
	}
	return r, nil
}

// EncodeAuthResult encodes res into a TLV payload.
func EncodeAuthResult(res AuthResult) ([]byte, error) {
	var buf []byte
	buf = appendTLVUint32(buf, TagStatus, uint32(res.Status))
	return appendTLVString(buf, TagMessage, res.Message)
}

// DecodeAuthResult decodes a MsgAuthResult TLV payload.
func DecodeAuthResult(payload []byte) (AuthResult, error) {
	var (
		res       AuthResult
		hasStatus bool
	)
	err := parseTLVs(payload, func(tag byte, val []byte) error {
		switch tag {
		case TagStatus:
			if len(val) != 4 {
				return fmt.Errorf("ipc: invalid status length %d", len(val))
			}
			res.Status = Status(binary.BigEndian.Uint32(val))
			hasStatus = true
		case TagMessage:
			res.Message = string(val)
		}
		return nil
	})
	if err != nil {
		return AuthResult{}, err
	}
	if !hasStatus {
		return AuthResult{}, errors.New("ipc: AuthResult missing status tag")
	}
	return res, nil
}
