package ipc

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFrameRoundTrips(t *testing.T) {
	var buf bytes.Buffer

	begin := AuthBegin{
		Username: "alice",
		Service:  "sudo",
		RHost:    "192.0.2.10",
		TTY:      "/dev/pts/1",
		Mode:     "piv",
		Flags:    FlagPINRequired | FlagCue | FlagDebug,
		Device:   "0",
		Slot:     "9a",
	}
	bPayload, err := EncodeAuthBegin(begin)
	if err != nil {
		t.Fatalf("EncodeAuthBegin: %v", err)
	}
	if err := WriteFrame(&buf, MsgAuthBegin, bPayload); err != nil {
		t.Fatalf("WriteFrame AuthBegin: %v", err)
	}

	prompt := Prompt{Style: PromptEchoOff, Text: "Smartcard PIN: "}
	pPayload, err := EncodePrompt(prompt)
	if err != nil {
		t.Fatalf("EncodePrompt: %v", err)
	}
	if err := WriteFrame(&buf, MsgPrompt, pPayload); err != nil {
		t.Fatalf("WriteFrame Prompt: %v", err)
	}

	reply := PromptReply{Response: []byte("123456"), ErrCode: 0}
	rPayload, err := EncodePromptReply(reply)
	if err != nil {
		t.Fatalf("EncodePromptReply: %v", err)
	}
	if err := WriteFrame(&buf, MsgPromptReply, rPayload); err != nil {
		t.Fatalf("WriteFrame PromptReply: %v", err)
	}

	res := AuthResult{Status: StatusSuccess, Message: "authenticated via PIV"}
	resPayload, err := EncodeAuthResult(res)
	if err != nil {
		t.Fatalf("EncodeAuthResult: %v", err)
	}
	if err := WriteFrame(&buf, MsgAuthResult, resPayload); err != nil {
		t.Fatalf("WriteFrame AuthResult: %v", err)
	}

	// Read back in order.
	f1, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame 1: %v", err)
	}
	if f1.Type != MsgAuthBegin {
		t.Fatalf("frame 1 type = %d, want %d", f1.Type, MsgAuthBegin)
	}
	gotBegin, err := DecodeAuthBegin(f1.Payload)
	if err != nil {
		t.Fatalf("DecodeAuthBegin: %v", err)
	}
	if gotBegin != begin {
		t.Fatalf("got AuthBegin %+v, want %+v", gotBegin, begin)
	}

	f2, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame 2: %v", err)
	}
	gotPrompt, err := DecodePrompt(f2.Payload)
	if err != nil {
		t.Fatalf("DecodePrompt: %v", err)
	}
	if gotPrompt != prompt {
		t.Fatalf("got Prompt %+v, want %+v", gotPrompt, prompt)
	}

	f3, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame 3: %v", err)
	}
	gotReply, err := DecodePromptReply(f3.Payload)
	if err != nil {
		t.Fatalf("DecodePromptReply: %v", err)
	}
	if string(gotReply.Response) != "123456" || gotReply.ErrCode != 0 {
		t.Fatalf("got PromptReply %+v", gotReply)
	}
	gotReply.Wipe()
	if gotReply.Response != nil {
		t.Fatal("Wipe did not clear Response")
	}

	f4, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame 4: %v", err)
	}
	gotRes, err := DecodeAuthResult(f4.Payload)
	if err != nil {
		t.Fatalf("DecodeAuthResult: %v", err)
	}
	if gotRes != res {
		t.Fatalf("got AuthResult %+v, want %+v", gotRes, res)
	}
}

func TestReadFrameRejectsInvalidVersionAndOversized(t *testing.T) {
	// Bad version.
	badVer := []byte{0x02, byte(MsgAuthBegin), 0, 0, 0, 0}
	if _, err := ReadFrame(bytes.NewReader(badVer)); err == nil {
		t.Fatal("expected error on invalid protocol version")
	}

	// Oversized length.
	var oversized [HeaderSize]byte
	oversized[0] = ProtocolVersion
	oversized[1] = byte(MsgAuthBegin)
	binary.BigEndian.PutUint32(oversized[2:6], MaxPayloadSize+1)
	if _, err := ReadFrame(bytes.NewReader(oversized[:])); err == nil {
		t.Fatal("expected error on oversized frame")
	}

	// Truncated TLV.
	if _, err := DecodeAuthBegin([]byte{TagUsername, 0, 10, 'a', 'b'}); err == nil {
		t.Fatal("expected error on truncated TLV")
	}
}
