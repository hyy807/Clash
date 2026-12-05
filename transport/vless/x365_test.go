package vless

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/gofrs/uuid/v5"

	N "github.com/ProjectClash/Clash/common/net"
)

func TestX365RequestAndResponse(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	id := uuid.FromStringOrNil("fe586856-88b5-43e3-951b-e8ff0aa51c29")
	vc := &Conn{
		ExtendedConn: N.NewExtendedConn(clientConn),
		id:           id,
		dst: &DstAddr{
			AddrType: 2,
			Addr:     []byte("example.com"),
			Port:     443,
		},
		x365: true,
	}

	payload := []byte("hello")
	requestLen := 4 + 1 + 1 + 16 + 2 + 1 + len("example.com") + len(payload)
	requests := make(chan []byte, 1)
	go func() {
		request := make([]byte, requestLen)
		if _, err := io.ReadFull(serverConn, request); err != nil {
			requests <- nil
			return
		}
		requests <- request
		_, _ = serverConn.Write([]byte("X365\x00ok"))
	}()

	if _, err := vc.Write(payload); err != nil {
		t.Fatal(err)
	}
	request := <-requests
	if request == nil {
		t.Fatal("server did not receive the x365 request")
	}

	want := bytes.NewBuffer(nil)
	want.WriteString("X365")
	want.WriteByte(1)
	want.WriteByte(CommandTCP)
	want.Write(id.Bytes())
	_ = binary.Write(want, binary.BigEndian, uint16(443))
	want.WriteByte(2)
	want.WriteString("example.com")
	want.Write(payload)
	if !bytes.Equal(request, want.Bytes()) {
		t.Fatalf("request mismatch\n got %x\nwant %x", request, want.Bytes())
	}

	response := make([]byte, 2)
	if _, err := io.ReadFull(vc, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != "ok" {
		t.Fatalf("response = %q, want ok", response)
	}
}
