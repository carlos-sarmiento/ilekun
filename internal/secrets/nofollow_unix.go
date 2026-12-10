//go:build unix

package secrets

import "syscall"

const noFollow = syscall.O_NOFOLLOW
