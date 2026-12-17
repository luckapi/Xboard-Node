//go:build with_quic

package nw3

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestAESPacketReference(t *testing.T) {
	var key [32]byte
	got := make([]byte, 32)
	if err := packetXOR(got, got, &key, make([]byte, 12), 0, true); err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != "66e94bd4ef8a2c3b884cfa59ca342b2e58e2fccefa7e3061367f1d57a4e7455a" {
		t.Fatalf("wrong AES-CTR reference stream: %x", got)
	}
}

func TestCoreTLSRecordsAcrossChunks(t *testing.T) {
	plain := []byte{22, 3, 3, 0, 2, 1, 2, 23, 3, 3, 0, 4, 3, 4, 5, 6, 22, 3, 3, 0, 1, 7}
	for _, useAES := range []bool{false, true} {
		writer := &maskedTCP{core: true}
		reader := &maskedTCP{core: true}
		if useAES {
			writer.writeAES = tcpAES(&writer.writeKey, writer.nonce[:])
			reader.readAES = tcpAES(&reader.readKey, reader.nonce[:])
		}
		encoded := make([]byte, len(plain))
		for off := 0; off < len(plain); {
			end := min(off+3, len(plain))
			if err := writer.transform(encoded[off:end], plain[off:end], uint64(off), &writer.writeState, false); err != nil {
				t.Fatal(err)
			}
			off = end
		}
		if !bytes.Equal(encoded[12:16], plain[12:16]) || bytes.Equal(encoded[:12], plain[:12]) {
			t.Fatalf("core used incorrect masking ranges: %x", encoded)
		}
		for i := range encoded {
			b := encoded[i : i+1]
			if err := reader.transform(b, b, uint64(i), &reader.readState, true); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(encoded, plain) {
			t.Fatalf("record recovery differs: %x", encoded)
		}
	}
}

func TestMorphQUICMaskingRanges(t *testing.T) {
	var key [32]byte
	nonce := make([]byte, 12)
	for _, useAES := range []bool{false, true} {
		for _, size := range []int{25, 41, 42, 1200} {
			for _, first := range []byte{0x40, 0xc0} {
				for _, core := range []bool{false, true} {
					plain := bytes.Repeat([]byte{first}, size)
					wire := make([]byte, size)
					if err := transformPacket(wire, plain, &key, nonce, useAES, core, false); err != nil {
						t.Fatal(err)
					}
					if core && size > 41 && first == 0x40 && !bytes.Equal(wire[25:size-16], plain[25:size-16]) {
						t.Fatal("short-header payload was unexpectedly masked")
					}
					if err := transformPacket(wire, wire, &key, nonce, useAES, core, true); err != nil || !bytes.Equal(wire, plain) {
						t.Fatalf("QUIC mask round trip: aes=%t core=%t size=%d first=%x error=%v", useAES, core, size, first, err)
					}
				}
			}
		}
	}
}
