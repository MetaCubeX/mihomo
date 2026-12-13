package inbound

import (
	"fmt"
	"net"
	"os"

	"github.com/metacubex/wireguard-go/ipc/namedpipe"
	"golang.org/x/sys/windows"
)

const SupportNamedPipe = true

// systemSDDL is the fallback Security Descriptor set on the namedpipe.
// It provides read/write access only to the local system.
const systemSDDL = "D:PAI(A;OICI;GWGR;;;SY)"

// defaultWindowsSDDL builds the default Security Descriptor for the namedpipe,
// restricting read/write access to the current process user SID and local system.
func defaultWindowsSDDL() string {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return systemSDDL
	}
	defer token.Close()

	tokenUser, err := token.GetTokenUser()
	if err != nil || tokenUser == nil || tokenUser.User.Sid == nil {
		return systemSDDL
	}

	sid := tokenUser.User.Sid.String()
	if sid == "" || sid == "S-1-5-18" {
		return systemSDDL
	}
	return fmt.Sprintf("D:PAI(A;OICI;GWGR;;;%s)(A;OICI;GWGR;;;SY)", sid)
}

func ListenNamedPipe(path string) (net.Listener, error) {
	sddl := os.Getenv("LISTEN_NAMEDPIPE_SDDL")
	if sddl == "" {
		sddl = defaultWindowsSDDL()
	}
	securityDescriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	namedpipeLC := namedpipe.ListenConfig{
		SecurityDescriptor: securityDescriptor,
		InputBufferSize:    256 * 1024,
		OutputBufferSize:   256 * 1024,
	}
	return namedpipeLC.Listen(path)
}
