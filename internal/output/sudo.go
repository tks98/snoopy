package output

import (
	"os"
	"strconv"
)

// GiveToSudoUser makes the user who ran snoopy with sudo the owner of a file
// it created, which only its owner can read. As root otherwise, or as another
// user, it does nothing.
func GiveToSudoUser(f *os.File) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid, ok := sudoUser(os.Getenv)
	if !ok {
		return nil
	}
	return f.Chown(uid, gid)
}

func sudoUser(getenv func(string) string) (uid, gid int, ok bool) {
	u, err := strconv.ParseUint(getenv("SUDO_UID"), 10, 31)
	if err != nil || u == 0 {
		return 0, 0, false
	}
	g, err := strconv.ParseUint(getenv("SUDO_GID"), 10, 31)
	if err != nil {
		return 0, 0, false
	}
	return int(u), int(g), true
}
