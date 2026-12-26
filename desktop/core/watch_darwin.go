package main

import (
	"os"
	"syscall"
)

// Darwin lacks Job Objects. Attach to this exact parent before main can
// consume the configuration or start a listener. No polling in steady state.
func init() {
	if len(os.Args) != 2 || os.Args[1] != "run" {
		return
	}
	parent := os.Getppid()
	if parent <= 1 {
		os.Exit(1)
	}
	fd, err := syscall.Kqueue()
	if err != nil {
		os.Exit(1)
	}
	event := syscall.Kevent_t{Fflags: syscall.NOTE_EXIT}
	syscall.SetKevent(&event, parent, syscall.EVFILT_PROC, syscall.EV_ADD|syscall.EV_ONESHOT)
	if _, err = syscall.Kevent(fd, []syscall.Kevent_t{event}, nil, nil); err != nil || os.Getppid() != parent {
		os.Exit(1)
	}
	go func() {
		var events [1]syscall.Kevent_t
		for {
			_, err := syscall.Kevent(fd, nil, events[:], nil)
			if err != syscall.EINTR {
				// Parent exit or a broken watch. Either must close every socket.
				os.Exit(1)
			}
		}
	}()
}
