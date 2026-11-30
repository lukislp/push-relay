package keys

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"runtime"
	"strings"

	"github.com/lukislp/push-relay/internal/ports"
)

// File is a ports.KeySource over a directory:
//
//	<root>/<key-type>/<kid>
//
// one file per key, named by its kid, in the encoding described in the package comment.
// Entries whose name starts with '.' are ignored (a mounted secret volume keeps its
// bookkeeping there). Every other entry must be a regular file, or a link to one, with a
// valid kid; a file readable by its group or by others is refused wherever the operating
// system reports permission bits (everywhere but Windows), so a key file is mode 0400 or
// 0600 and owned by the user the relay runs as. The directory is opened as a root, so no
// name can lead outside of it.
type File struct {
	root string
}

// NewFile returns a source for the directory root. It fails when root is not a directory.
func NewFile(root string) (*File, error) {
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		return nil, errors.New("keys: the key directory is not a readable directory")
	}
	return &File{root: root}, nil
}

// Keys implements ports.KeySource.
func (f *File) Keys(_ context.Context, keyType string) (map[string][]byte, error) {
	if !ports.ValidKeyType(keyType) {
		return nil, ErrBadKeyType
	}
	root, err := os.OpenRoot(f.root)
	if err != nil {
		return nil, errors.New("keys: cannot open the key directory")
	}
	defer func() { _ = root.Close() }()

	entries, err := fs.ReadDir(root.FS(), keyType)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ports.ErrNoKeys, keyType)
	}
	if err != nil {
		return nil, errors.New("keys: cannot read the directory of the key type")
	}
	out := map[string][]byte{}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if !validKID(name) {
			return nil, keyError(ErrBadKID, path.Join(keyType, name))
		}
		key, err := readKeyFile(root, keyType, name)
		if err != nil {
			return nil, err
		}
		out[name] = key
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %s", ports.ErrNoKeys, keyType)
	}
	return out, nil
}

// readKeyFile reads and decodes one key file.
func readKeyFile(root *os.Root, keyType, kid string) ([]byte, error) {
	where := path.Join(keyType, kid)
	file, err := root.Open(where)
	if err != nil {
		return nil, keyError(ErrBadKey, where)
	}
	defer func() { _ = file.Close() }()
	fi, err := file.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, keyError(ErrBadKey, where)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, keyError(ErrInsecureFile, where)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxOpaqueKeyBytes+1))
	if err != nil || len(raw) > maxOpaqueKeyBytes {
		return nil, keyError(ErrBadKey, where)
	}
	key, err := decodeValue(keyType, raw, true)
	if err != nil {
		return nil, keyError(err, where)
	}
	return key, nil
}
