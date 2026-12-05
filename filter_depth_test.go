package ldapserver

import (
	"strings"
	"testing"
)

// berTLV encodes a tag, a definite length and a value.
func berTLV(tag byte, value []byte) []byte {
	var header []byte
	switch n := len(value); {
	case n < 0x80:
		header = []byte{tag, byte(n)}
	case n < 0x100:
		header = []byte{tag, 0x81, byte(n)}
	default:
		header = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	}
	return append(header, value...)
}

// searchWithNestedNot returns a SearchRequest whose filter is (cn=*) wrapped
// in depth-1 not filters.
func searchWithNestedNot(depth int) []byte {
	filter := berTLV(0x87, []byte("cn"))
	for i := 1; i < depth; i++ {
		filter = berTLV(0xa2, filter)
	}
	request := []byte{
		0x04, 0x00, // baseObject
		0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, // scope, derefAliases
		0x02, 0x01, 0x00, 0x02, 0x01, 0x00, // sizeLimit, timeLimit
		0x01, 0x01, 0x00, // typesOnly
	}
	request = append(request, filter...)
	request = append(request, 0x30, 0x00) // attributes
	return berTLV(0x30, append([]byte{0x02, 0x01, 0x01}, berTLV(0x63, request)...))
}

// The message decoder must bound filter nesting: unbounded recursion lets an
// unauthenticated client exhaust the stack, which recover cannot catch.
func TestDecodeMessageLimitsFilterDepth(t *testing.T) {
	if _, err := decodeMessage(searchWithNestedNot(100)); err != nil {
		t.Errorf("100 levels: unexpected error: %.200s", err)
	}
	for _, depth := range []int{101, 10000} {
		_, err := decodeMessage(searchWithNestedNot(depth))
		if err == nil {
			t.Errorf("%d levels: expected an error", depth)
		} else if !strings.Contains(err.Error(), "filter nested deeper than") {
			t.Errorf("%d levels: unexpected error: %.200s", depth, err)
		}
	}
}
