package store

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/bcrypt"
)

// The password hash lives in its own file rather than in state.json. A running
// serve keeps the state in memory, and its next write would wipe a password set
// by a passwd command running alongside it.

// SetPassword stores the bcrypt hash of the password.
func SetPassword(path string, password []byte) error {
	if len(password) < 8 {
		return errors.New("the password must be at least 8 characters long")
	}
	hash, err := bcrypt.GenerateFromPassword(password, 12)
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		return errors.New("the password is longer than 72 bytes, which bcrypt does not support")
	}
	if err != nil {
		return err
	}
	if err := WriteAtomic(path, hash); err != nil {
		return fmt.Errorf("writing the password: %w", err)
	}
	return nil
}

// PasswordHash reads the hash. fs.ErrNotExist means that no password is set.
func PasswordHash(path string) ([]byte, error) { return os.ReadFile(path) }

func CheckPassword(hash []byte, password string) bool {
	return bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
}
