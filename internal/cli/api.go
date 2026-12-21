package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/kubnid/cli/internal/registry"
)

// Response is a service's answer.
type Response struct {
	Status int
	Body   []byte
	JSON   any // decoded body when it is JSON
}

// call sends one request to a service. The token goes only to the service's own origin, taken from the registry
// (the description's servers field is ignored, ACC-071).
func (a *App) call(ctx context.Context, svc *registry.Service, public bool, method, path string, query url.Values, body []byte, contentType string) (*Response, error) {
	origin, err := svc.Origin()
	if err != nil {
		return nil, err
	}
	u := origin + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kubnid-cli/"+a.Version)
	if body != nil {
		req.Header.Set("Content-Type", contentType)
	}
	if !public {
		tok, err := a.Session.AccessToken(ctx, svc.Resource, permissionNames(svc))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	res, err := a.HTTP.Do(req)
	if err != nil {
		return nil, fail("cannot reach %s: %v", svc.Name, unwrapURL(err))
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	r := &Response{Status: res.StatusCode, Body: b}
	if len(b) > 0 && strings.Contains(res.Header.Get("Content-Type"), "json") {
		var v any
		if json.Unmarshal(b, &v) == nil {
			r.JSON = v
		}
	}
	if res.StatusCode/100 != 2 {
		return r, httpError(svc.Name, res, r)
	}
	return r, nil
}

func permissionNames(svc *registry.Service) []string {
	out := make([]string, 0, len(svc.Permissions))
	for p := range svc.Permissions {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func unwrapURL(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

// httpError turns a refusal into a stable exit code and a readable message. Both error shapes of the platform
// are read: {error, error_description, scope, role} (kubnid-access) and {error: {code, message, fix}}.
func httpError(service string, res *http.Response, r *Response) error {
	code, msg, hint := "", "", ""
	if m, ok := r.JSON.(map[string]any); ok {
		switch e := m["error"].(type) {
		case string:
			code = e
			msg, _ = m["error_description"].(string)
			if s, _ := m["scope"].(string); s != "" && code == "insufficient_scope" {
				hint = fmt.Sprintf("your session lacks the permission %s; if it was added recently, run kubnid login", s)
			}
			if role, _ := m["role"].(string); role != "" && code == "forbidden" {
				hint = fmt.Sprintf("this needs the role %s in the workspace: ask its owner", role)
			}
		case map[string]any:
			code, _ = e["code"].(string)
			msg, _ = e["message"].(string)
			if f, _ := e["fix"].(string); f != "" {
				hint = f
			}
		}
	}
	if code == "" {
		code = http.StatusText(res.StatusCode)
	}
	text := fmt.Sprintf("%s: %s", service, code)
	if msg != "" {
		text += ": " + msg
	}
	exit := ExitFailure
	switch res.StatusCode {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		exit = ExitUsage
	case http.StatusUnauthorized:
		exit = ExitSignedOut
		if hint == "" {
			hint = "run kubnid login"
		}
	case http.StatusForbidden:
		exit = ExitRefused
	case http.StatusNotFound:
		exit = ExitNotFound
	}
	return &ExitError{Code: exit, Msg: text, Hint: hint}
}

// waitTask follows a task of a service until it ends, with the service's own long polling (?wait=).
func (a *App) waitTask(ctx context.Context, svc *registry.Service, taskOp string, id string) (*Response, error) {
	deadline := time.Now().Add(30 * time.Minute)
	for {
		path := strings.Replace(taskOp, "{id}", url.PathEscape(id), 1)
		r, err := a.call(ctx, svc, false, http.MethodGet, path, url.Values{"wait": {"25"}}, nil, "")
		if err != nil {
			return r, err
		}
		state := ""
		if m, ok := r.JSON.(map[string]any); ok {
			state, _ = m["state"].(string)
		}
		switch state {
		case "done", "failed", "cancelled", "canceled":
			if state != "done" {
				return r, &ExitError{Code: ExitFailure, Msg: fmt.Sprintf("task %s %s", id, state)}
			}
			return r, nil
		}
		if time.Now().After(deadline) {
			return r, fail("task %s still %s after 30 minutes", id, state)
		}
		select {
		case <-ctx.Done():
			return r, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
