package admission

import (
	"errors"
	"os"
	"path/filepath"
)

func writeConfig(path, content string, mode uint32) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".firebreak-*.tmp")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	if e = f.Chmod(os.FileMode(mode)); e == nil {
		e = preserveOwner(path, name)
	}
	if e == nil {
		_, e = f.WriteString(content)
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	dir, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	return errors.Join(dir.Sync(), dir.Close())
}
