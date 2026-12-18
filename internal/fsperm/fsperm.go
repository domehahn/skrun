// Package fsperm checks and sets owner-only access on the files that hold credentials (receipt keys, skvault lease and token files, secret
// files handed to a development process).
//
// Platform rule. On Unix "owner-only" is the permission bits: a file whose mode grants anything to group or others (mode & 0o077 != 0) is
// refused. On Windows mode bits do not exist (Go maps only the read-only attribute onto them), so the equivalent rule is applied to the file's
// security descriptor instead: the DACL may grant read, write, delete or permission/ownership changes only to the current user, LocalSystem
// and BUILTIN\Administrators (the principals that can read any file of the user anyway), and the file must be owned by one of them (an owner
// can always rewrite the DACL). A missing or NULL DACL, or an access-allowed ACE of a type this check does not parse, is refused. The check
// is never skipped: there is no platform on which an unverifiable file is accepted.
package fsperm

import (
	"fmt"
	"os"
)

// CheckOwnerOnly returns nil when only the owner (see the package comment for Windows) can access path, and otherwise an error that says who
// else can. It follows symlinks like os.Stat; callers check that the file is regular themselves.
func CheckOwnerOnly(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	return checkOwnerOnly(path, fi)
}

// MakePrivateDir restricts an existing directory to its owner: mode 0700 on Unix; on Windows a protected DACL (no inherited entries) that
// grants full control to the current user only, inherited by everything created inside it.
func MakePrivateDir(path string) error {
	if err := makePrivateDir(path); err != nil {
		return fmt.Errorf("restrict %s to its owner: %w", path, err)
	}
	return nil
}
