//go:build windows

package fspermtest

import "golang.org/x/sys/windows"

func setDACL(path, sddl string) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + tu.User.Sid.String() + ")" + sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// WD is Everyone; FR is generic file read.
func exposeToOthers(path string) error { return setDACL(path, "(A;;FR;;;WD)") }

func makeOwnerOnly(path string) error { return setDACL(path, "") }
