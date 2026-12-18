//go:build !windows

package main

func maybeRunWindowsService(_ []string) (handled bool, exitCode int) {
	return false, 0
}
