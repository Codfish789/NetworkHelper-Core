//go:build windows

package main

import (
	"context"
	"time"

	"golang.org/x/sys/windows/svc"
)

type coreWindowsService struct {
	args     []string
	exitCode int
}

func (s *coreWindowsService) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending, WaitHint: 5000}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- runServeWithContext(ctx, s.args)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case code := <-done:
			cancel()
			s.exitCode = code
			status <- svc.Status{State: svc.StopPending, WaitHint: 5000}
			if code != 0 {
				return true, uint32(code)
			}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 10000}
				cancel()
				select {
				case code := <-done:
					s.exitCode = code
				case <-time.After(10 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func maybeRunWindowsService(args []string) (handled bool, exitCode int) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, 0
	}
	handler := &coreWindowsService{args: args}
	if err := svc.Run("NetworkHelperCore", handler); err != nil {
		return true, 1
	}
	return true, handler.exitCode
}
