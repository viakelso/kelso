package transfer

import (
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"syscall"
)

// Handler serves the folder within the browser's container: PUT, GET and DELETE of /name.
func Handler(root *os.Root) http.Handler {
	mux := http.NewServeMux()
	for method, do := range map[string]func(*os.Root, string, http.ResponseWriter, *http.Request) error{
		http.MethodPut: put, http.MethodGet: get, http.MethodDelete: remove,
	} {
		mux.HandleFunc(method+" /{name}", func(w http.ResponseWriter, r *http.Request) {
			name := r.PathValue("name")
			if !valid(name) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch err := do(root, name, w, r); {
			case err == nil:
			case errors.Is(err, os.ErrExist):
				w.WriteHeader(http.StatusConflict)
			case errors.Is(err, syscall.ENOSPC):
				// The answer goes out while the file still comes in, and the connection stays until it has been read.
				c := http.NewResponseController(w)
				_ = c.EnableFullDuplex()
				w.WriteHeader(http.StatusInsufficientStorage)
				_ = c.Flush()
				_, _ = io.Copy(io.Discard, r.Body)
			case errors.Is(err, errBroken):
				w.WriteHeader(http.StatusBadRequest)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
	}
	return mux
}

var errBroken = errors.New("transfer: broken off")

// put writes under a hidden name first, so that a page never gets a part of a file.
func put(root *os.Root, name string, _ http.ResponseWriter, r *http.Request) error {
	if _, err := root.Lstat(name); err == nil {
		return os.ErrExist // before all of it is sent
	}
	hidden := ".upload-" + rand.Text()
	f, err := root.OpenFile(hidden, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(hidden) }()
	_, err = io.Copy(f, r.Body)
	if err = errors.Join(err, f.Close()); err != nil {
		if errors.Is(err, syscall.ENOSPC) {
			return err
		}
		return errBroken
	}
	return root.Link(hidden, name) // fails if the name has been taken since
}

func get(root *os.Root, name string, w http.ResponseWriter, _ *http.Request) error {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a pipe would wait for a writer
	if err != nil {
		return err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return err
	}
	if !i.Mode().IsRegular() {
		return os.ErrNotExist
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(i.Size(), 10))
	_, _ = io.CopyN(w, f, i.Size()) // with less than it said, the connection ends, and the other side knows
	return nil
}

func remove(root *os.Root, name string, _ http.ResponseWriter, _ *http.Request) error {
	if i, err := root.Lstat(name); err != nil {
		return err
	} else if i.IsDir() {
		return os.ErrNotExist
	}
	return root.Remove(name)
}
