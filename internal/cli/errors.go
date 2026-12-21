package cli

import (
	"errors"
	"fmt"

	"github.com/kubnid/cli/internal/auth"
)

// Stable exit codes (spec kubnid-access, chapter Architecture).
const (
	ExitOK        = 0
	ExitFailure   = 1
	ExitUsage     = 2
	ExitSignedOut = 3
	ExitRefused   = 4
	ExitNotFound  = 5
)

// ExitError carries an exit code and a message for standard error. Hint is a next step, printed on its own line.
type ExitError struct {
	Code int
	Msg  string
	Hint string
}

func (e *ExitError) Error() string { return e.Msg }

func usage(format string, a ...any) error {
	return &ExitError{Code: ExitUsage, Msg: fmt.Sprintf(format, a...)}
}

func fail(format string, a ...any) error {
	return &ExitError{Code: ExitFailure, Msg: fmt.Sprintf(format, a...)}
}

// codeOf maps any error to its exit code and message.
func codeOf(err error) (int, string, string) {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code, ee.Msg, ee.Hint
	}
	if errors.Is(err, auth.ErrSignedOut) || errors.Is(err, auth.ErrExpired) || errors.Is(err, auth.ErrAgentRefused) {
		return ExitSignedOut, err.Error(), ""
	}
	return ExitFailure, err.Error(), ""
}
