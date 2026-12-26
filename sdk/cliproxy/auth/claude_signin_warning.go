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

var notifyClaudeSignIn = func(message, command string, loginArgs []string) {
	if runtime.GOOS != "darwin" || testing.Testing() {
		return
	}
	go func() {
		out, err := exec.Command(
			"osascript",
			"-e", "on run argv",
			"-e", `button returned of (display alert "CLIProxyAPI" message (item 1 of argv) as critical buttons {"OK", "Copy command", "Sign in"} default button "Sign in" cancel button "OK")`,
			"-e", "end run",
			message,
		).Output()
		if err != nil {
			return
		}
		switch strings.TrimSpace(string(out)) {
		case "Copy command":
			cmd := exec.Command("pbcopy")
			cmd.Stdin = strings.NewReader(command)
			_ = cmd.Run()
		case "Sign in":
			_ = exec.Command(os.Args[0], loginArgs...).Run()
		}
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
	loginArgs := append(append([]string(nil), os.Args[1:]...), "-claude-login")
	login := strings.Join(append([]string{filepath.Base(os.Args[0])}, loginArgs...), " ")
	message := "Claude account " + account + " needs sign-in. Run: " + login
	log.Warn(message)
	notifyClaudeSignIn(message, login, loginArgs)
}
