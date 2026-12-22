package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

const maxTaskTLSClientHelloBytes = 64 << 10

func readTLSClientHello(reader io.Reader) ([]byte, string, bool, error) {
	var wire bytes.Buffer
	handshake := make([]byte, 0, 4096)
	for records := 0; records < 16 && wire.Len() < maxTaskTLSClientHelloBytes; records++ {
		var header [5]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return nil, "", false, err
		}
		if header[0] != 22 {
			return nil, "", false, errors.New("CONNECT payload is not a TLS handshake")
		}
		version := binary.BigEndian.Uint16(header[1:3])
		if version < 0x0301 || version > 0x0303 {
			return nil, "", false, errors.New("unsupported TLS record version")
		}
		recordLength := int(binary.BigEndian.Uint16(header[3:5]))
		if recordLength == 0 || recordLength > 1<<14 || wire.Len()+len(header)+recordLength > maxTaskTLSClientHelloBytes {
			return nil, "", false, errors.New("TLS ClientHello exceeds the inspection limit")
		}
		payload := make([]byte, recordLength)
		if _, err := io.ReadFull(reader, payload); err != nil {
			return nil, "", false, err
		}
		_, _ = wire.Write(header[:])
		_, _ = wire.Write(payload)
		handshake = append(handshake, payload...)
		if len(handshake) < 4 {
			continue
		}
		if handshake[0] != 1 {
			return nil, "", false, errors.New("TLS handshake does not start with ClientHello")
		}
		helloLength := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
		if helloLength > maxTaskTLSClientHelloBytes-4 {
			return nil, "", false, errors.New("TLS ClientHello exceeds the inspection limit")
		}
		if len(handshake) < 4+helloLength {
			continue
		}
		serverName, encryptedClientHello, err := parseTLSClientHello(handshake[4 : 4+helloLength])
		if err != nil {
			return nil, "", false, err
		}
		return append([]byte(nil), wire.Bytes()...), serverName, encryptedClientHello, nil
	}
	return nil, "", false, errors.New("incomplete TLS ClientHello")
}

func parseTLSClientHello(body []byte) (string, bool, error) {
	if len(body) < 35 {
		return "", false, errors.New("truncated TLS ClientHello")
	}
	offset := 34
	sessionLength := int(body[offset])
	offset++
	if sessionLength > 32 || !takeTLSHelloBytes(body, &offset, sessionLength) {
		return "", false, errors.New("invalid TLS session ID")
	}
	cipherLength, ok := takeTLSHelloUint16(body, &offset)
	if !ok || cipherLength < 2 || cipherLength%2 != 0 || !takeTLSHelloBytes(body, &offset, int(cipherLength)) {
		return "", false, errors.New("invalid TLS cipher list")
	}
	compressionLength, ok := takeTLSHelloUint8(body, &offset)
	if !ok || compressionLength == 0 || !takeTLSHelloBytes(body, &offset, int(compressionLength)) {
		return "", false, errors.New("invalid TLS compression list")
	}
	if offset == len(body) {
		return "", false, nil
	}
	extensionsLength, ok := takeTLSHelloUint16(body, &offset)
	if !ok || int(extensionsLength) != len(body)-offset {
		return "", false, errors.New("invalid TLS extension list")
	}
	extensions := body[offset:]
	serverName := ""
	hasServerNameExtension := false
	encryptedClientHello := false
	for len(extensions) > 0 {
		if len(extensions) < 4 {
			return "", false, errors.New("truncated TLS extension")
		}
		extensionType := binary.BigEndian.Uint16(extensions[:2])
		extensionLength := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if extensionLength > len(extensions) {
			return "", false, errors.New("invalid TLS extension length")
		}
		value := extensions[:extensionLength]
		extensions = extensions[extensionLength:]
		switch extensionType {
		case 0:
			if hasServerNameExtension {
				return "", false, errors.New("duplicate TLS server name extension")
			}
			hasServerNameExtension = true
			name, err := parseTLSServerName(value)
			if err != nil {
				return "", false, err
			}
			serverName = name
		case 0xfe0d:
			encryptedClientHello = true
		}
	}
	return serverName, encryptedClientHello, nil
}

func parseTLSServerName(extension []byte) (string, error) {
	if len(extension) < 2 {
		return "", errors.New("truncated TLS server name list")
	}
	listLength := int(binary.BigEndian.Uint16(extension[:2]))
	if listLength == 0 || listLength != len(extension)-2 {
		return "", errors.New("invalid TLS server name list")
	}
	entries := extension[2:]
	serverName := ""
	for len(entries) > 0 {
		if len(entries) < 3 {
			return "", errors.New("truncated TLS server name entry")
		}
		nameType := entries[0]
		nameLength := int(binary.BigEndian.Uint16(entries[1:3]))
		entries = entries[3:]
		if nameLength == 0 || nameLength > len(entries) {
			return "", errors.New("invalid TLS server name length")
		}
		name := string(entries[:nameLength])
		entries = entries[nameLength:]
		if nameType != 0 {
			continue
		}
		if serverName != "" || !validTLSServerName(name) {
			return "", errors.New("invalid TLS host name")
		}
		serverName = name
	}
	return serverName, nil
}

func validTLSServerName(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-') {
				return false
			}
		}
	}
	return true
}

func takeTLSHelloUint8(body []byte, offset *int) (uint8, bool) {
	if !takeTLSHelloBytes(body, offset, 1) {
		return 0, false
	}
	return body[*offset-1], true
}

func takeTLSHelloUint16(body []byte, offset *int) (uint16, bool) {
	if !takeTLSHelloBytes(body, offset, 2) {
		return 0, false
	}
	return binary.BigEndian.Uint16(body[*offset-2 : *offset]), true
}

func takeTLSHelloBytes(body []byte, offset *int, length int) bool {
	if length < 0 || *offset < 0 || *offset > len(body) || length > len(body)-*offset {
		return false
	}
	*offset += length
	return true
}
