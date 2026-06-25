package cfaccess

import (
	"context"
	"os/exec"
	"runtime"
)

func defaultOpenBrowser(ctx context.Context, target string) error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		command = "open"
		args = []string{target}
	case "windows":
		command = "rundll32"
		args = []string{"url.dll,FileProtocolHandler", target}
	default:
		command = "xdg-open"
		args = []string{target}
	}
	return exec.CommandContext(ctx, command, args...).Start()
}
