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

// PAM modules that authenticate with an SSH agent, such as pam_ssh_agent_auth for sudo, ask it to sign a request shaped like an SSH login
// pam_ssh_agent_auth (0.10.2 and later) and pam_rssh (1.2.3 and later, with challenge=pam_ssh_agent_auth) use the same layout:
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
// The message type and the service are never what an SSH server rebuilds for a login, so the signature can't be used to log in
// The module checks the signature against the bytes it generated, including a random cookie, so the details it reports describe the host and the command that the signature unlocks
// pam_rssh's default challenge is random bytes, which can't be told apart from any other data, so it's refused
const (
	// sshMsgUserAuthTrustRequest is the message type PAM modules put where an SSH login has SSH_MSG_USERAUTH_REQUEST
	sshMsgUserAuthTrustRequest = 54
	// sshPAMService is the service PAM modules put where an SSH login has "ssh-connection"
	sshPAMService = "pam_ssh_agent_auth"
	// pamSessionIDTagV1 starts the structured session ID (PAM_SSH_AGENT_AUTH_REQUESTv1)
	pamSessionIDTagV1 = 101
	// pamMinCookieLength is the shortest random cookie pam_ssh_agent_auth generates
	// It's also the shortest session ID accepted, since every format contains at least that much randomness
	pamMinCookieLength = 16
	// pamOpaqueSessionIDLength is the length of the random session ID sent by openSUSE's build of pam_ssh_agent_auth
	pamOpaqueSessionIDLength = 128
	// pamMaxCommandArgs caps the number of command line arguments read from a request
	pamMaxCommandArgs = 1024
)

// sshAgentPAMNotePrefix is prepended to the user's --note on sign requests from PAM modules
const sshAgentPAMNotePrefix = "PAM auth"

// errPAMNotAllowed is returned for PAM authentication requests when the agent wasn't started with --allow-pam
var errPAMNotAllowed = errors.New("the request is a PAM authentication, such as sudo with pam_ssh_agent_auth, which the agent signs only when started with --allow-pam")

// pamAuthRequest is what a PAM module asks the agent to sign
type pamAuthRequest struct {
	// RUser is the requesting user named in the request
	RUser string
	// Details is nil when the session ID is opaque random bytes, as in openSUSE's build of pam_ssh_agent_auth
	Details *pamAuthDetails
}

// pamAuthDetails is the information carried by a structured session ID
// The values come from the host that runs the PAM module
type pamAuthDetails struct {
	// User is the user being authenticated (PAM_USER), which for sudo is the user running it
	User string
	// RUser is the requesting user (PAM_RUSER)
	RUser string
	// Service is the PAM service, such as sudo
	Service string
	// Cwd is the working directory
	Cwd string
	// Command is the command line of the program, empty when the module couldn't read it
	Command []string
	// Hostname is the name of the host that runs the PAM module
	Hostname string
	// Time is when the module created the request, by the host's clock
	Time time.Time
}

// pamSessionIDV1 is the structured session ID of pam_ssh_agent_auth 0.10.2 and later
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

// isPAMAuthRequest reports whether data is shaped like a PAM authentication request, without validating it
func isPAMAuthRequest(data []byte) bool {
	var req sshUserAuthSignedData
	err := ssh.Unmarshal(data, &req)
	if err != nil {
		return false
	}

	return req.Type == sshMsgUserAuthTrustRequest && req.Service == sshPAMService
}

// parsePAMAuthRequest checks that data is what a PAM module asks the agent to sign with key, and returns what it reports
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

	res := pamAuthRequest{RUser: req.User}

	// A session ID that starts with the tag must be a valid structured one
	// Opaque random session IDs start with the tag only by chance (one in 2^32)
	// The length check above guarantees the 4 bytes of the tag
	if binary.BigEndian.Uint32(req.SessionID) != pamSessionIDTagV1 {
		// The only other format accepted is openSUSE's random session ID, which always has the same length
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

// parsePAMSessionIDV1 parses the structured session ID of pam_ssh_agent_auth 0.10.2 and later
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
		// The time only describes the request: a relayed request is always fresh, and a replayed one carries a cookie the module no longer accepts
		Time: time.Unix(int64(min(sid.Time, uint64(1<<62))), 0), //nolint:gosec
	}, nil
}

// parsePAMAction parses the command line in a structured session ID
// It's empty when the module couldn't read the command line, otherwise it's a count followed by that many strings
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

// sshAgentPAMNote returns the note shown to the user for PAM authentication approvals
// It names the PAM service, the user, and the host, as far as they fit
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

// appendPAMNotePart appends " word value" to the note, shortening value if needed, or leaves the note unchanged if it doesn't fit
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

// pamLogAttrs returns the details of a PAM request to log next to its verification code
// The note has room only for a summary, so the log is where the command line can be checked
func pamLogAttrs(req *pamAuthRequest) []any {
	if req == nil {
		return nil
	}
	if req.Details == nil {
		return []any{slog.String("pamRUser", req.RUser)}
	}

	command := "(not reported)"
	if len(req.Details.Command) > 0 {
		quoted := make([]string, len(req.Details.Command))
		for i, arg := range req.Details.Command {
			quoted[i] = shellQuote(arg)
		}
		command = strings.Join(quoted, " ")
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
