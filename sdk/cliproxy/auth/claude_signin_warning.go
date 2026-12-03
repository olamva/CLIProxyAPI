package auth

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	log "github.com/sirupsen/logrus"
)

var claudeSignInWarned sync.Map

var notifyClaudeSignIn = func(message string) {
	if runtime.GOOS != "darwin" || testing.Testing() {
		return
	}
	go func() {
		_ = exec.Command("osascript", "-e", "on run argv", "-e", `display alert "CLIProxyAPI" message (item 1 of argv) as critical`, "-e", "end run", message).Run()
	}()
}

func warnClaudeSignIn(auth *Auth) {
	if auth == nil || !strings.EqualFold(strings.TrimSpace(auth.Provider), "claude") {
		return
	}
	if _, warned := claudeSignInWarned.LoadOrStore(auth.ID+"\x00"+authRefreshToken(auth), struct{}{}); warned {
		return
	}
	_, account := auth.AccountInfo()
	if account == "" {
		account = auth.ID
	}
	login := strings.Join(append([]string{filepath.Base(os.Args[0])}, os.Args[1:]...), " ") + " -claude-login"
	message := "Claude account " + account + " needs sign-in. Run: " + login
	log.Warn(message)
	notifyClaudeSignIn(message)
}
