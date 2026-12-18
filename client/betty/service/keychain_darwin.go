package main

/*
#cgo LDFLAGS: -framework Foundation -framework Security
#include <stdlib.h>
#include <string.h>
#include <Security/SecBase.h>
int readItem(const char *, void **, int *);
int writeItem(const char *, const void *, int);
int deleteItem(const char *);
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"unsafe"
)

type macSecretStore interface {
	readSecret(string) ([]byte, error)
	writeSecret(string, []byte) error
	deleteSecret(string) error
}

type installation struct{ macSecretStore }
type keychain struct{}

func (*installation) profilePath() string              { return "profiles.v1" }
func (*installation) pendingPath(digest string) string { return "pending." + digest }

func keychainError(code C.int) error {
	switch code {
	case C.errSecSuccess:
		return nil
	case C.errSecItemNotFound:
		return os.ErrNotExist
	default:
		return fmt.Errorf("Связка ключей macOS недоступна (код %d)", int(code))
	}
}
func (keychain) readSecret(account string) ([]byte, error) {
	name := C.CString(account)
	defer C.free(unsafe.Pointer(name))
	var p unsafe.Pointer
	var n C.int
	if err := keychainError(C.readItem(name, &p, &n)); err != nil {
		return nil, err
	}
	defer C.free(p)
	defer clear(unsafe.Slice((*byte)(p), int(n)))
	return C.GoBytes(p, n), nil
}
func (keychain) writeSecret(account string, data []byte) error {
	if len(data) == 0 {
		return errors.New("Пустая запись связки ключей")
	}
	name := C.CString(account)
	defer C.free(unsafe.Pointer(name))
	return keychainError(C.writeItem(name, unsafe.Pointer(&data[0]), C.int(len(data))))
}
func (keychain) deleteSecret(account string) error {
	name := C.CString(account)
	defer C.free(unsafe.Pointer(name))
	return keychainError(C.deleteItem(name))
}
