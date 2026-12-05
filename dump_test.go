package ldapserver

import "testing"

// Message bytes carry credentials, so they reach the log only on opt-in.
func TestDumpIsOptIn(t *testing.T) {
	b := []byte{0x30, 0x0c, 0xff}

	for _, c := range []*client{{}, {srv: NewServer()}} {
		if got := c.dump(b); got != "" {
			t.Errorf("default: got %q, want no dump", got)
		}
	}

	s := NewServer()
	s.DumpMessages = true
	if got, want := (&client{srv: s}).dump(b), " - hex=300cff"; got != want {
		t.Errorf("opt-in: got %q, want %q", got, want)
	}
}
