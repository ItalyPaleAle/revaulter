//go:build unix

package cmd

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// pam_ssh_agent_auth (0.10.2+) and pam_rssh (1.2.3+ with challenge=pam_ssh_agent_auth) send an SSH-login-shaped request:
//
//	string    session ID (see pamSessionIDV1)
//	byte      54 (SSH2_MSG_USERAUTH_TRUST_REQUEST)
//	string    requesting user
//	string    "pam_ssh_agent_auth"
//	string    "publickey"
//	byte      1
//	string    public key algorithm
//	string    public key blob
//
// Message type 54 and service "pam_ssh_agent_auth" never match an SSH login (50 / "ssh-connection"), so the signature can't be used to log in
// pam_rssh's default random-byte challenge is indistinguishable from arbitrary data and is refused
const (
	// sshMsgUserAuthTrustRequest is SSH2_MSG_USERAUTH_TRUST_REQUEST
	sshMsgUserAuthTrustRequest = 54
	// sshPAMService is the SSH service name used by pam_ssh_agent_auth and pam_rssh
	sshPAMService = "pam_ssh_agent_auth"
	// pamSessionIDTagV1 is the tag for structured session IDs (PAM_SSH_AGENT_AUTH_REQUESTv1)
	pamSessionIDTagV1 = 101
	// pamMinCookieLength is the minimum random cookie (and session ID) length accepted
	pamMinCookieLength = 16
	// pamOpaqueSessionIDLength is the fixed random session ID length sent by openSUSE's pam_ssh_agent_auth build
	pamOpaqueSessionIDLength = 128
	// pamMaxCommandArgs caps the number of command arguments parsed from a request
	pamMaxCommandArgs = 1024
	// sshAgentPAMNotePrefix is prepended to the user's --note on PAM sign requests
	sshAgentPAMNotePrefix = "PAM auth"
)

// errPAMNotAllowed is returned for PAM requests when the agent wasn't started with --allow-pam
var errPAMNotAllowed = errors.New("the request is a PAM authentication, such as sudo with pam_ssh_agent_auth")

// pamAuthRequest holds the parsed metadata from a PAM sign request
type pamAuthRequest struct {
	RUser string
	// Details is nil for opaque random session IDs (openSUSE's pam_ssh_agent_auth build)
	Details *pamAuthDetails
}

// pamAuthDetails holds metadata from a structured session ID, reported by the remote PAM host
type pamAuthDetails struct {
	// User is PAM_USER (for sudo, the user running sudo)
	User string
	// RUser is PAM_RUSER
	RUser   string
	Service string
	Cwd     string
	// Command is empty when the module couldn't read argv
	Command  []string
	Hostname string
	Time     time.Time
}

// pamSessionIDV1 is the wire layout of PAM_SSH_AGENT_AUTH_REQUESTv1
type pamSessionIDV1 struct {
	Tag      uint32
	Cookie   []byte
	User     string
	RUser    string
	Service  string
	Cwd      string
	Action   []byte
	Hostname string
	Time     uint64
}

// isPAMAuthRequest reports whether data has a PAM request header without full validation
func isPAMAuthRequest(data []byte) bool {
	var req sshUserAuthSignedData
	err := ssh.Unmarshal(data, &req)
	if err != nil {
		return false
	}

	return req.Type == sshMsgUserAuthTrustRequest && req.Service == sshPAMService
}

// parsePAMAuthRequest validates a PAM sign request for key and returns its parsed metadata
func parsePAMAuthRequest(data []byte, key ssh.PublicKey) (pamAuthRequest, error) {
	if key == nil {
		return pamAuthRequest{}, errors.New("missing SSH public key")
	}

	var req sshUserAuthSignedData
	err := ssh.Unmarshal(data, &req)
	if err != nil {
		return pamAuthRequest{}, fmt.Errorf("%w: %w", errUnsupportedSignData, err)
	}

	switch {
	case len(req.SessionID) < pamMinCookieLength:
		return pamAuthRequest{}, fmt.Errorf("%w: the PAM session ID is too short", errUnsupportedSignData)
	case req.Type != sshMsgUserAuthTrustRequest:
		return pamAuthRequest{}, fmt.Errorf("%w: unexpected message type %d", errUnsupportedSignData, req.Type)
	case req.Service != sshPAMService:
		return pamAuthRequest{}, fmt.Errorf("%w: unexpected service %q", errUnsupportedSignData, req.Service)
	case req.Method != sshAuthMethodPublicKey:
		return pamAuthRequest{}, fmt.Errorf("%w: unexpected method %q", errUnsupportedSignData, req.Method)
	case req.HasSignature != 1:
		return pamAuthRequest{}, fmt.Errorf("%w: the request doesn't carry a signature", errUnsupportedSignData)
	case req.Algorithm != key.Type():
		return pamAuthRequest{}, fmt.Errorf("%w: unexpected key algorithm %q", errUnsupportedSignData, req.Algorithm)
	case !bytes.Equal(req.PublicKey, key.Marshal()):
		return pamAuthRequest{}, fmt.Errorf("%w: the request is for another key", errUnsupportedSignData)
	case len(req.Rest) != 0:
		return pamAuthRequest{}, fmt.Errorf("%w: unexpected data after the key", errUnsupportedSignData)
	}

	res := pamAuthRequest{
		RUser: req.User,
	}

	// Structured session IDs start with pamSessionIDTagV1 (at least 4 bytes guaranteed by pamMinCookieLength)
	// Anything else must match openSUSE's fixed-length opaque random session ID
	if binary.BigEndian.Uint32(req.SessionID) != pamSessionIDTagV1 {
		if len(req.SessionID) != pamOpaqueSessionIDLength {
			return pamAuthRequest{}, fmt.Errorf("%w: unrecognized PAM session ID of %d bytes", errUnsupportedSignData, len(req.SessionID))
		}

		return res, nil
	}

	details, err := parsePAMSessionIDV1(req.SessionID)
	if err != nil {
		return pamAuthRequest{}, fmt.Errorf("%w: invalid PAM session ID: %w", errUnsupportedSignData, err)
	}
	if details.RUser != req.User {
		return pamAuthRequest{}, fmt.Errorf("%w: the request names two different requesting users", errUnsupportedSignData)
	}
	res.Details = details

	return res, nil
}

// parsePAMSessionIDV1 parses a PAM_SSH_AGENT_AUTH_REQUESTv1 session ID
func parsePAMSessionIDV1(data []byte) (*pamAuthDetails, error) {
	var sid pamSessionIDV1
	err := ssh.Unmarshal(data, &sid)
	if err != nil {
		return nil, err
	}

	if sid.Tag != pamSessionIDTagV1 {
		return nil, fmt.Errorf("unexpected tag %d", sid.Tag)
	}
	if len(sid.Cookie) < pamMinCookieLength {
		return nil, fmt.Errorf("the cookie is %d bytes, fewer than %d", len(sid.Cookie), pamMinCookieLength)
	}

	command, err := parsePAMAction(sid.Action)
	if err != nil {
		return nil, err
	}

	return &pamAuthDetails{
		User:     sid.User,
		RUser:    sid.RUser,
		Service:  sid.Service,
		Cwd:      sid.Cwd,
		Command:  command,
		Hostname: sid.Hostname,
		// Timestamp is informational only (replay protection comes from the module's random cookie)
		Time: time.Unix(int64(min(sid.Time, uint64(1<<62))), 0), //nolint:gosec
	}, nil
}

// parsePAMAction parses the argv encoding in a structured session ID (empty, or uint32 count followed by SSH strings)
func parsePAMAction(data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) < 4 {
		return nil, errors.New("the command line is truncated")
	}

	count := binary.BigEndian.Uint32(data)
	data = data[4:]
	// Every argument takes at least 4 bytes for its length, so a larger count can't be valid
	if count > pamMaxCommandArgs || int(count) > len(data)/4 {
		return nil, fmt.Errorf("invalid command line argument count %d", count)
	}

	args := make([]string, 0, count)
	for range count {
		if len(data) < 4 {
			return nil, errors.New("the command line is truncated")
		}
		n := binary.BigEndian.Uint32(data)
		data = data[4:]
		if uint64(n) > uint64(len(data)) {
			return nil, errors.New("the command line is truncated")
		}
		args = append(args, string(data[:n]))
		data = data[n:]
	}
	if len(data) != 0 {
		return nil, errors.New("unexpected data after the command line")
	}

	return args, nil
}

// sshAgentPAMNote builds the approval note for a PAM request, adding service, user, and host as room allows
func sshAgentPAMNote(extra string, req pamAuthRequest) string {
	note := sshAgentPAMNotePrefix
	if extra != "" {
		note += " " + extra
	}

	if req.Details == nil {
		return appendPAMNotePart(note, "as", req.RUser)
	}

	// Parts that don't fit are shortened or left out, starting from the last one
	note = appendPAMNotePart(note, "", req.Details.Service)
	note = appendPAMNotePart(note, "as", req.Details.User)
	note = appendPAMNotePart(note, "on", req.Details.Hostname)

	return note
}

// appendPAMNotePart appends a sanitized part to note, truncating or skipping it if it won't fit
func appendPAMNotePart(note string, word string, value string) string {
	value = sanitizeSSHUserForNote(value)
	if value == "" {
		return note
	}

	sep := " "
	if word != "" {
		sep = " " + word + " "
	}

	// A value that fits is added whole, however little room is left
	room := protocolv2.MaxNoteLength - len(note) - len(sep)
	if len(value) > room {
		if room < len("x...") {
			return note
		}

		value = value[:room-len("...")] + "..."
	}

	return note + sep + value
}

// pamLogAttrs returns slog attributes for a PAM request, including fields too long for the approval note
func pamLogAttrs(req *pamAuthRequest) []any {
	if req == nil {
		return nil
	}

	if req.Details == nil {
		return []any{
			slog.String("pamRUser", req.RUser),
		}
	}

	command := "(not reported)"
	if len(req.Details.Command) > 0 {
		var b strings.Builder
		for i, arg := range req.Details.Command {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(shellQuote(arg))
		}
		command = b.String()
	}

	return []any{
		slog.String("pamService", req.Details.Service),
		slog.String("pamUser", req.Details.User),
		slog.String("pamRUser", req.Details.RUser),
		slog.String("pamHost", req.Details.Hostname),
		slog.String("pamCwd", req.Details.Cwd),
		slog.String("pamCommand", command),
		slog.Time("pamTime", req.Details.Time),
	}
}
