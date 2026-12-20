// Package etext implements the request/response envelope ("etext") used by the
// camera's online protocol. Validated by 69+12 round-trip samples and live
// use against the service endpoint.
//
// Envelope (grade A):
//
//	etext = urlencode(base64(RAW))
//	RAW   = HDR(32B) || PREFIX(random) || PAYLOAD || SUFFIX(random)
//	PAYLOAD = base64(RSA_PKCS1_v15(body, pubkey)) XOR k      (body <= 117 bytes)
//	        = base64(body) XOR k                             (body > 117 bytes)
//	HDR[15] = PAYLOAD start offset   HDR[21] = SUFFIX length   HDR[31] = k
//
// The RSA ciphertext is written in **little-endian** byte order; big-endian is
// rejected by the service (decisive experiment, 2026-10-19: same body/envelope,
// big-endian -> empty body, little-endian -> "Auth OK!").
//
// The public key is a public interface constant of the protocol, not firmware
// (see NOTICE.md).
package etext

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
)

// RSA-1024 public key: modulus captured as the little-endian 128-byte form of
// the CryptoAPI PUBLICKEYBLOB, e = 65537.
var rsaModulusLE = []byte{
	0xa9, 0x41, 0x17, 0xb3, 0x0e, 0xcb, 0x0b, 0x20, 0xe8, 0x3b, 0x74, 0x52, 0x47, 0xa8, 0x24, 0x5b,
	0x34, 0x2d, 0xe0, 0x6f, 0xf9, 0xe1, 0x39, 0x91, 0x61, 0x4b, 0xb4, 0x34, 0x2b, 0x4a, 0xdb, 0x4a,
	0x8d, 0xc1, 0x6a, 0x57, 0xd3, 0x6b, 0x9b, 0x3b, 0xbb, 0x9a, 0x04, 0xce, 0x2d, 0x53, 0x1f, 0x24,
	0x27, 0xfe, 0xb1, 0xec, 0xd4, 0x33, 0x6b, 0x46, 0x67, 0x08, 0x76, 0x60, 0x5e, 0xd1, 0x9e, 0x33,
	0x1d, 0xca, 0x94, 0x3a, 0x03, 0xe0, 0x68, 0x64, 0x04, 0x7a, 0x88, 0xb9, 0x3d, 0x8d, 0x83, 0x43,
	0x3a, 0x46, 0xa7, 0x3e, 0x82, 0x9d, 0xe0, 0xbb, 0x27, 0x9f, 0x11, 0x8f, 0xbe, 0x56, 0xab, 0x76,
	0x33, 0x99, 0xae, 0x72, 0x0f, 0x9a, 0xab, 0xb3, 0x1f, 0x6b, 0x3a, 0xc6, 0x45, 0x00, 0xd0, 0xf3,
	0x80, 0xf2, 0xb6, 0x36, 0xb3, 0xf3, 0x79, 0x08, 0x0d, 0xa1, 0xab, 0xaf, 0x96, 0x77, 0xd4, 0x9d,
}

const (
	rsaBytes    = 128 // 1024-bit
	pkcs1Max    = rsaBytes - 11
	headerSize  = 32
	minJunkSize = 128
	maxJunkSize = 249
)

var (
	// RSA modulus (big-endian integer) and exponent.
	rsaN *big.Int
	rsaE = big.NewInt(0x10001)

	// ErrTooLong is returned for a body that exceeds the PKCS#1 v1.5 limit in a
	// context where the plaintext fallback is not allowed.
	ErrTooLong = errors.New("etext: body exceeds PKCS#1 v1.5 limit (117 bytes)")
	// ErrBadEnvelope is returned for input that is not a decodable envelope.
	ErrBadEnvelope = errors.New("etext: malformed envelope")
)

func init() {
	rsaN = new(big.Int).SetBytes(reverse(rsaModulusLE))
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// RSAPublicKey returns the modulus (big-endian) and exponent of the protocol
// key, for diagnostics and the probe log.
func RSAPublicKey() (*big.Int, *big.Int) { return new(big.Int).Set(rsaN), new(big.Int).Set(rsaE) }

// RSAPkcs1v15Encrypt performs RSA-1024 PKCS#1 v1.5 encryption and returns the
// 128-byte ciphertext in **little-endian** order.
func RSAPkcs1v15Encrypt(data []byte) ([]byte, error) {
	if len(data) > pkcs1Max {
		return nil, ErrTooLong
	}
	psLen := rsaBytes - 3 - len(data)
	em := make([]byte, 0, rsaBytes)
	em = append(em, 0x00, 0x02)
	for len(em) < 2+psLen {
		b := make([]byte, psLen)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		for _, x := range b {
			if x != 0 && len(em) < 2+psLen {
				em = append(em, x)
			}
		}
	}
	em = append(em, 0x00)
	em = append(em, data...)
	m := new(big.Int).SetBytes(em)
	c := new(big.Int).Exp(m, rsaE, rsaN)
	return reverse(c.FillBytes(make([]byte, rsaBytes))), nil
}

// Encode turns a request body into an etext value.
//
// Segment rule (grade A, 69-sample survey): bodies up to 117 bytes are
// RSA-encrypted; longer bodies are base64'd in the clear — that is the original
// tool's own behaviour and is preserved deliberately.
func Encode(body []byte) (string, error) {
	var blob []byte
	if len(body) <= pkcs1Max {
		ct, err := RSAPkcs1v15Encrypt(body)
		if err != nil {
			return "", err
		}
		blob = ct
	} else {
		blob = body
	}
	payload := []byte(base64.StdEncoding.EncodeToString(blob))

	k := byte(0)
	junk := make([]byte, 2)
	if _, err := rand.Read(junk); err != nil {
		return "", err
	}
	var kb [1]byte
	if _, err := rand.Read(kb[:]); err != nil {
		return "", err
	}
	k = kb[0]

	poff := int(junk[0])%(maxJunkSize-minJunkSize+1) + minJunkSize
	slen := int(junk[1])%(maxJunkSize-minJunkSize+1) + minJunkSize

	hdr := make([]byte, headerSize)
	if _, err := rand.Read(hdr); err != nil {
		return "", err
	}
	hdr[15] = byte(poff)
	hdr[21] = byte(slen)
	hdr[31] = k

	raw := make([]byte, 0, poff+len(payload)+slen)
	raw = append(raw, hdr...)
	prefix := make([]byte, poff-headerSize)
	if _, err := rand.Read(prefix); err != nil {
		return "", err
	}
	raw = append(raw, prefix...)
	for _, c := range payload {
		raw = append(raw, c^k)
	}
	suffix := make([]byte, slen)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	raw = append(raw, suffix...)

	return url.QueryEscape(base64.StdEncoding.EncodeToString(raw)), nil
}

// Envelope is the decoded view of an etext value.
type Envelope struct {
	RawLen   int
	PayOff   int
	SufLen   int
	XORKey   byte
	PayLen   int
	Mode     string // "rsa" or "plain"
	Body     []byte // only for "plain"
	Cipher   []byte // 128-byte RSA ciphertext for "rsa"
	PayloadB []byte
}

// DecodeEnvelope decodes an envelope (for self-tests and response parsing).
func DecodeEnvelope(etextValue string) (Envelope, error) {
	unquoted, err := url.QueryUnescape(etextValue)
	if err != nil {
		unquoted = etextValue
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimRight(unquoted, "="))
	if err != nil {
		// tolerate unpadded input
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(unquoted, "="))
		if err != nil {
			return Envelope{}, ErrBadEnvelope
		}
	}
	if len(raw) < headerSize+2 {
		return Envelope{}, ErrBadEnvelope
	}
	k := raw[31]
	poff := int(raw[15])
	slen := int(raw[21])
	if poff+minJunkSize-headerSize > len(raw) || poff < headerSize {
		return Envelope{}, ErrBadEnvelope
	}
	payLen := len(raw) - poff - slen
	if payLen <= 0 {
		return Envelope{}, ErrBadEnvelope
	}
	payload := make([]byte, payLen)
	for i := 0; i < payLen; i++ {
		payload[i] = raw[poff+i] ^ k
	}
	ct, err := base64.StdEncoding.DecodeString(strings.TrimRight(string(payload), "="))
	if err != nil {
		ct, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(string(payload), "="))
		if err != nil {
			return Envelope{}, ErrBadEnvelope
		}
	}
	env := Envelope{RawLen: len(raw), PayOff: poff, SufLen: slen, XORKey: k,
		PayLen: payLen, PayloadB: payload}
	printable := 0
	for _, c := range ct {
		if c >= 0x20 && c < 0x7f {
			printable++
		}
	}
	if float64(printable)/float64(max(1, len(ct))) > 0.85 {
		env.Mode = "plain"
		env.Body = ct
	} else {
		env.Mode = "rsa"
		env.Cipher = ct
	}
	return env, nil
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// SelfTest checks the envelope invariants: header fields, payload length,
// randomisation, and both segment modes.
func SelfTest() error {
	body := []byte("acc_login=admin&acc_password=TEST&t_sign=1729000000")
	e1, err := Encode(body)
	if err != nil {
		return err
	}
	d, err := DecodeEnvelope(e1)
	if err != nil {
		return err
	}
	if d.Mode != "rsa" || len(d.Cipher) != rsaBytes || d.PayLen != 172 {
		return fmt.Errorf("etext: short-body envelope wrong: %+v", d)
	}
	if d.PayOff+d.PayLen+d.SufLen != d.RawLen {
		return fmt.Errorf("etext: header/sizes inconsistent: %+v", d)
	}
	e2, err := Encode(body)
	if err != nil {
		return err
	}
	if e1 == e2 {
		return errors.New("etext: randomisation did not take effect")
	}
	long := append(append([]byte(strings.Repeat("L", 60)), "0001"...), []byte(strings.Repeat("R", 60))...)
	e3, err := Encode(long)
	if err != nil {
		return err
	}
	d3, err := DecodeEnvelope(e3)
	if err != nil {
		return err
	}
	if d3.Mode != "plain" || string(d3.Body) != string(long) {
		return fmt.Errorf("etext: long-body envelope wrong: %+v", d3)
	}
	return nil
}
