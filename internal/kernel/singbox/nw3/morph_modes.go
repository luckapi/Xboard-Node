//go:build with_quic

package nw3

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const aesTCPMax = uint64(1) << 48

func tcpAES(key *[32]byte, nonce []byte) cipher.Block {
	mac := hmac.New(sha256.New, key[:])
	mac.Write(nonce)
	block, _ := aes.NewCipher(mac.Sum(nil)[:16])
	return block
}

func aesXOR(block cipher.Block, iv [aes.BlockSize]byte, dst, src []byte, offset uint64) {
	binary.BigEndian.PutUint64(iv[8:], binary.BigEndian.Uint64(iv[8:])+offset/aes.BlockSize)
	stream := cipher.NewCTR(block, iv[:])
	var discard [aes.BlockSize]byte
	if skip := offset % aes.BlockSize; skip != 0 {
		stream.XORKeyStream(discard[:skip], discard[:skip])
	}
	stream.XORKeyStream(dst, src)
}

func tcpXOR(block cipher.Block, dst, src []byte, key *[32]byte, nonce []byte, offset uint64) error {
	if block == nil {
		return xorAt(dst, src, key, nonce, offset)
	}
	if offset > aesTCPMax || uint64(len(src)) > aesTCPMax-offset {
		return fmt.Errorf("NW3 Morph keystream exhausted")
	}
	aesXOR(block, [16]byte{}, dst, src, offset)
	return nil
}

type tlsMaskState struct {
	header [5]byte
	used   int
	left   int
	pass   bool
}

// transform tracks record boundaries independently of socket reads or writes.
func (s *tlsMaskState) transform(dst, src []byte, offset uint64, decode bool, xor func([]byte, []byte, uint64) error) error {
	for len(src) != 0 {
		var n int
		if s.left != 0 {
			n = min(len(src), s.left)
			if s.pass {
				copy(dst[:n], src[:n])
			} else if err := xor(dst[:n], src[:n], offset); err != nil {
				return err
			}
			s.left -= n
		} else {
			n = min(len(src), len(s.header)-s.used)
			if !decode {
				copy(s.header[s.used:], src[:n])
			}
			if err := xor(dst[:n], src[:n], offset); err != nil {
				return err
			}
			if decode {
				copy(s.header[s.used:], dst[:n])
			}
			s.used += n
			if s.used == len(s.header) {
				s.left = int(binary.BigEndian.Uint16(s.header[3:]))
				s.pass = s.header[0] == 23 && s.header[1] == 3 && s.header[2] == 3 && s.left <= 18432
				s.used = 0
			}
		}
		dst, src, offset = dst[n:], src[n:], offset+uint64(n)
	}
	return nil
}

func packetXOR(dst, src []byte, key *[32]byte, nonce []byte, offset uint64, useAES bool) error {
	if !useAES {
		return xorAt(dst, src, key, nonce, offset)
	}
	block, _ := aes.NewCipher(key[:16])
	var iv [16]byte
	copy(iv[:12], nonce)
	aesXOR(block, iv, dst, src, offset)
	return nil
}

func transformPacket(dst, src []byte, key *[32]byte, nonce []byte, useAES, core, decode bool) error {
	if !core || len(src) <= 41 {
		return packetXOR(dst, src, key, nonce, 0, useAES)
	}
	first := src[0]
	if err := packetXOR(dst[:25], src[:25], key, nonce, 0, useAES); err != nil {
		return err
	}
	if decode {
		first = dst[0]
	}
	if first&0x80 != 0 {
		return packetXOR(dst[25:], src[25:], key, nonce, 25, useAES)
	}
	tail := len(src) - 16
	copy(dst[25:tail], src[25:tail])
	return packetXOR(dst[tail:], src[tail:], key, nonce, uint64(tail), useAES)
}
