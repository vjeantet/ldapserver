package ldapserver

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReadLdapMessageBytesHonoursMaxSize(t *testing.T) {
	// rawBindRequest announces 25 bytes of content.
	if _, err := readLdapMessageBytes(bufio.NewReader(bytes.NewReader(rawBindRequest)), 24); err == nil {
		t.Error("limit 24: expected an error")
	} else if !strings.Contains(err.Error(), "exceeds the limit") {
		t.Errorf("limit 24: unexpected error: %v", err)
	}

	got, err := readLdapMessageBytes(bufio.NewReader(bytes.NewReader(rawBindRequest)), 25)
	if err != nil {
		t.Fatalf("limit 25: unexpected error: %v", err)
	}
	if !bytes.Equal(*got, rawBindRequest) {
		t.Errorf("limit 25: got %x, want %x", *got, rawBindRequest)
	}
}

func TestReadLdapMessageBytesTruncated(t *testing.T) {
	truncated := rawBindRequest[:len(rawBindRequest)-5]
	_, err := readLdapMessageBytes(bufio.NewReader(bytes.NewReader(truncated)), DefaultMaxMessageSize)
	if err != io.ErrUnexpectedEOF {
		t.Errorf("got %v, want io.ErrUnexpectedEOF", err)
	}
}

// A header alone must not make the server allocate the size it announces.
func TestReadLdapMessageBytesAllocatesAsReceived(t *testing.T) {
	const announced = 64 << 20
	header := []byte{0x30, 0x84, announced >> 24, announced >> 16 & 0xff, announced >> 8 & 0xff, announced & 0xff}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := readLdapMessageBytes(bufio.NewReader(bytes.NewReader(header)), announced)
	runtime.ReadMemStats(&after)

	if err != io.ErrUnexpectedEOF {
		t.Errorf("got %v, want io.ErrUnexpectedEOF", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Errorf("allocated %d bytes for a 6-byte header", allocated)
	}
}

func TestOversizedMessageClosesConnection(t *testing.T) {
	_, addr, stop := listenOnAvailablePort(t)
	defer stop()

	conn, err := net.DialTimeout("tcp", addr.String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// Header announcing 2 GiB - 1 of content.
	if _, err := conn.Write([]byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}); err != nil {
		t.Fatalf("write: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 16)); err != io.EOF {
		t.Errorf("got %v, want the server to close the connection", err)
	}
}

// A message may reach the server in several TCP segments.
func TestBindRequestSplitAcrossWrites(t *testing.T) {
	_, addr, stop := listenOnAvailablePort(t)
	defer stop()

	conn, err := net.DialTimeout("tcp", addr.String(), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	for _, part := range [][]byte{rawBindRequest[:1], rawBindRequest[1:10], rawBindRequest[10:]} {
		if _, err := conn.Write(part); err != nil {
			t.Fatalf("write: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	resp, err := decodeMessage(buf[:n])
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.ProtocolOpName() != "BindResponse" {
		t.Fatalf("expected BindResponse, got %s", resp.ProtocolOpName())
	}
}
