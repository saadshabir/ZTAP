package enforcer

import (
	"compress/gzip"
	"encoding/base64"
	"io"
	"strings"
	"sync"
)

// Cache the immutable ELF bytes. Each loadEngine call parses a fresh,
// independently mutable collection spec.
var engineObjectBytes = sync.OnceValues(func() ([]byte, error) {
	encoded := base64.NewDecoder(base64.StdEncoding, strings.NewReader(encodedEngine))
	reader, err := gzip.NewReader(encoded)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	return io.ReadAll(reader)
})
