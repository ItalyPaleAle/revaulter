//go:build unix

package cmd

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/italypaleale/revaulter/internal/clienttest"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// loadPAMVector reads a request captured from a PAM module, and the public key of the agent it was sent to
// The vectors were captured by running sudo with the module in containers of each distribution, against a test agent that saved what it was asked to sign
func loadPAMVector(t *testing.T, name string) ([]byte, ssh.PublicKey) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", "ssh-agent-pam", name+".bin"))
	require.NoError(t, err)
	pubLine, err := os.ReadFile(filepath.Join("testdata", "ssh-agent-pam", name+".pub"))
	require.NoError(t, err)
	key, _, _, _, err := ssh.ParseAuthorizedKey(pubLine)
	require.NoError(t, err)

	return data, key
}

// newTestPAMSessionID returns a structured session ID as pam_ssh_agent_auth 0.10.2 and later build it
// A nil command is encoded as unavailable
func newTestPAMSessionID(user string, command []string) pamSessionIDV1 {
	var action []byte
	if command != nil {
		action = binary.BigEndian.AppendUint32(nil, uint32(len(command))) //nolint:gosec
		for _, arg := range command {
			action = append(action, ssh.Marshal(struct{ S string }{S: arg})...)
		}
	}

	return pamSessionIDV1{
		Tag:      pamSessionIDTagV1,
		Cookie:   bytes.Repeat([]byte{0x42}, 32),
		User:     user,
		RUser:    user,
		Service:  "sudo",
		Cwd:      "/home/" + user,
		Action:   action,
		Hostname: "web1",
		Time:     1797578209,
	}
}

// newTestPAMAuthRequest returns what a PAM module asks the agent to sign for key
func newTestPAMAuthRequest(key ssh.PublicKey, sid pamSessionIDV1) sshUserAuthSignedData {
	return sshUserAuthSignedData{
		SessionID:    ssh.Marshal(sid),
		Type:         sshMsgUserAuthTrustRequest,
		User:         sid.RUser,
		Service:      sshPAMService,
		Method:       sshAuthMethodPublicKey,
		HasSignature: 1,
		Algorithm:    key.Type(),
		PublicKey:    key.Marshal(),
	}
}

func TestParsePAMAuthRequestCapturedVectors(t *testing.T) {
	sudoIDCommand := []string{"sudo", "/usr/bin/id", "-u"}
	tests := []struct {
		name    string
		opaque  bool
		command []string
	}{
		// Debian and Ubuntu: upstream format, with the command line
		{name: "debian13-psaa-0.10.3-ecdsa", command: sudoIDCommand},
		{name: "debian13-psaa-0.10.3-ed25519", command: sudoIDCommand},
		{name: "ubuntu2204-psaa-0.10.3-ecdsa", command: sudoIDCommand},
		// RHEL 9 and rebuilds: upstream format, without the command line
		{name: "rocky9-psaa-0.10.4-ecdsa"},
		{name: "alma9-psaa-0.10.4-ed25519"},
		// openSUSE: the session ID is random bytes
		{name: "tumbleweed-psaa-0.10.4-ecdsa", opaque: true},
		{name: "leap16-psaa-0.10.4-ed25519", opaque: true},
		// pam_rssh with challenge=pam_ssh_agent_auth
		{name: "pam_rssh-1.2.3-psaa-ecdsa", command: sudoIDCommand},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, key := loadPAMVector(t, tt.name)
			require.True(t, isPAMAuthRequest(data))

			req, err := parsePAMAuthRequest(data, key)
			require.NoError(t, err)
			require.Equal(t, "alice", req.RUser)

			// The same request for another key is refused
			_, err = parsePAMAuthRequest(data, newTestSSHPublicKey(t))
			require.ErrorIs(t, err, errUnsupportedSignData)

			if tt.opaque {
				require.Nil(t, req.Details)
				require.Equal(t, "PAM auth as alice", sshAgentPAMNote("", req))
				return
			}

			require.NotNil(t, req.Details)
			require.Equal(t, "sudo", req.Details.Service)
			require.Equal(t, "alice", req.Details.User)
			require.Equal(t, "alice", req.Details.RUser)
			require.Equal(t, "/home/alice", req.Details.Cwd)
			require.Equal(t, tt.command, req.Details.Command)
			require.NotEmpty(t, req.Details.Hostname)
			require.Equal(t, "PAM auth sudo as alice on "+req.Details.Hostname, sshAgentPAMNote("", req))
		})
	}
}

func TestPAMRSSHRandomChallengeIsRefused(t *testing.T) {
	// pam_rssh's default challenge is 32 random bytes, which can't be told apart from a digest of anything else
	data, key := loadPAMVector(t, "pam_rssh-1.2.3-random-ecdsa")
	require.Len(t, data, 32)
	require.False(t, isPAMAuthRequest(data))

	_, _, err := sshAgentSignNote(data, key, "", true)
	require.ErrorIs(t, err, errUnsupportedSignData)
}

func TestSSHAgentSignNotePAMRequiresOptIn(t *testing.T) {
	data, key := loadPAMVector(t, "debian13-psaa-0.10.3-ecdsa")

	_, pamReq, err := sshAgentSignNote(data, key, "laptop", false)
	require.ErrorIs(t, err, errUnsupportedSignData)
	require.ErrorIs(t, err, errPAMNotAllowed)
	require.Nil(t, pamReq)

	note, pamReq, err := sshAgentSignNote(data, key, "laptop", true)
	require.NoError(t, err)
	require.NotNil(t, pamReq)
	require.True(t, strings.HasPrefix(note, "PAM auth laptop sudo as alice on "), note)
}

func TestParsePAMAuthRequest(t *testing.T) {
	key := newTestSSHPublicKey(t)

	t.Run("structured session ID", func(t *testing.T) {
		data := ssh.Marshal(newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", []string{"sudo", "systemctl", "restart", "web"})))
		req, err := parsePAMAuthRequest(data, key)
		require.NoError(t, err)
		require.NotNil(t, req.Details)
		require.Equal(t, []string{"sudo", "systemctl", "restart", "web"}, req.Details.Command)
		require.Equal(t, "web1", req.Details.Hostname)
		require.Equal(t, int64(1797578209), req.Details.Time.Unix())
	})

	t.Run("command line unavailable", func(t *testing.T) {
		data := ssh.Marshal(newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil)))
		req, err := parsePAMAuthRequest(data, key)
		require.NoError(t, err)
		require.NotNil(t, req.Details)
		require.Nil(t, req.Details.Command)
	})

	t.Run("opaque session ID", func(t *testing.T) {
		req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
		req.SessionID = bytes.Repeat([]byte{0x7f}, 128)
		res, err := parsePAMAuthRequest(ssh.Marshal(req), key)
		require.NoError(t, err)
		require.Nil(t, res.Details)
		require.Equal(t, "deploy", res.RUser)
	})

	rejected := map[string]func() sshUserAuthSignedData{
		"a short session ID": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.SessionID = bytes.Repeat([]byte{0x7f}, pamMinCookieLength-1)
			return req
		},
		"another method": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.Method = sshAuthMethodPublicKeyHostBound
			return req
		},
		"no signature flag": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.HasSignature = 0
			return req
		},
		"an unknown signature flag": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.HasSignature = 2
			return req
		},
		"an opaque session ID shorter than openSUSE's": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.SessionID = bytes.Repeat([]byte{0x7f}, pamOpaqueSessionIDLength-1)
			return req
		},
		"an opaque session ID longer than openSUSE's": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.SessionID = bytes.Repeat([]byte{0x7f}, pamOpaqueSessionIDLength+1)
			return req
		},
		"a structured session ID with an unknown tag": func() sshUserAuthSignedData {
			sid := newTestPAMSessionID("deploy", []string{"sudo", "id"})
			sid.Tag = pamSessionIDTagV1 + 1
			return newTestPAMAuthRequest(key, sid)
		},
		"another key algorithm": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.Algorithm = ssh.KeyAlgoED25519
			return req
		},
		"another key": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.PublicKey = newTestSSHPublicKey(t).Marshal()
			return req
		},
		"data after the key": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.Rest = []byte{0}
			return req
		},
		"a structured session ID with a short cookie": func() sshUserAuthSignedData {
			sid := newTestPAMSessionID("deploy", nil)
			sid.Cookie = []byte("short")
			return newTestPAMAuthRequest(key, sid)
		},
		"a structured session ID with trailing data": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.SessionID = append(req.SessionID, 0)
			return req
		},
		"a truncated structured session ID": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.SessionID = req.SessionID[:len(req.SessionID)-1]
			return req
		},
		"two different requesting users": func() sshUserAuthSignedData {
			req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
			req.User = "root"
			return req
		},
		"a command line with too many arguments": func() sshUserAuthSignedData {
			sid := newTestPAMSessionID("deploy", nil)
			sid.Action = binary.BigEndian.AppendUint32(nil, 1<<30)
			return newTestPAMAuthRequest(key, sid)
		},
		"a command line with trailing data": func() sshUserAuthSignedData {
			sid := newTestPAMSessionID("deploy", []string{"sudo"})
			sid.Action = append(sid.Action, 0)
			return newTestPAMAuthRequest(key, sid)
		},
		"a truncated command line": func() sshUserAuthSignedData {
			sid := newTestPAMSessionID("deploy", []string{"sudo", "id"})
			sid.Action = sid.Action[:len(sid.Action)-1]
			return newTestPAMAuthRequest(key, sid)
		},
	}
	for name, build := range rejected {
		t.Run("rejects "+name, func(t *testing.T) {
			_, err := parsePAMAuthRequest(ssh.Marshal(build()), key)
			require.ErrorIs(t, err, errUnsupportedSignData)
		})
	}

	t.Run("rejects a missing key", func(t *testing.T) {
		data := ssh.Marshal(newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil)))
		_, err := parsePAMAuthRequest(data, nil)
		require.Error(t, err)
	})

	t.Run("SSH logins aren't PAM requests", func(t *testing.T) {
		require.False(t, isPAMAuthRequest(ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy"))))

		// Neither the message type nor the service alone makes a request a PAM one
		req := newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
		req.Service = "ssh-connection"
		require.False(t, isPAMAuthRequest(ssh.Marshal(req)))
		req = newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", nil))
		req.Type = sshMsgUserAuthRequest
		require.False(t, isPAMAuthRequest(ssh.Marshal(req)))

		// Such hybrids are refused even with --allow-pam, since they are neither a login nor a PAM request
		_, _, err := sshAgentSignNote(ssh.Marshal(req), key, "", true)
		require.ErrorIs(t, err, errUnsupportedSignData)
	})
}

func TestSSHAgentPAMNote(t *testing.T) {
	details := &pamAuthDetails{User: "deploy", RUser: "deploy", Service: "sudo", Hostname: "web1.example.com"}

	require.Equal(t, "PAM auth as deploy", sshAgentPAMNote("", pamAuthRequest{RUser: "deploy"}))
	require.Equal(t, "PAM auth laptop as deploy", sshAgentPAMNote("laptop", pamAuthRequest{RUser: "deploy"}))
	require.Equal(t, "PAM auth sudo as deploy on web1.example.com", sshAgentPAMNote("", pamAuthRequest{RUser: "deploy", Details: details}))
	require.Equal(t, "PAM auth laptop sudo as deploy on web1.example.com", sshAgentPAMNote("laptop", pamAuthRequest{RUser: "deploy", Details: details}))

	// Values come from the remote host, so characters that notes can't contain are replaced
	odd := &pamAuthDetails{User: "de ploy", Service: "sudo", Hostname: "web1:22"}
	require.Equal(t, "PAM auth sudo as de_ploy on web1_22", sshAgentPAMNote("", pamAuthRequest{RUser: "de ploy", Details: odd}))

	// Long values are shortened and the note never exceeds the server's limit
	long := &pamAuthDetails{User: "deploy", Service: "sudo", Hostname: strings.Repeat("h", 100)}
	for _, extra := range []string{"", "laptop", strings.Repeat("n", sshAgentMaxUserNoteLength)} {
		note := sshAgentPAMNote(extra, pamAuthRequest{RUser: "deploy", Details: long})
		require.LessOrEqual(t, len(note), protocolv2.MaxNoteLength, note)
		body := protocolv2.RequestCreateBody{Note: note}
		require.True(t, body.ValidateNote(), note)
	}
	require.Equal(t, "PAM auth sudo as deploy on "+strings.Repeat("h", 50)+"...", sshAgentPAMNote("", pamAuthRequest{RUser: "deploy", Details: long}))

	// A short value is added whole when it fits, even if there's no room to shorten a longer one
	note := strings.Repeat("n", protocolv2.MaxNoteLength-len(" as su"))
	require.Equal(t, note+" as su", appendPAMNotePart(note, "as", "su"))
	require.Equal(t, note, appendPAMNotePart(note, "as", "bob"))
}

func TestPAMLogAttrs(t *testing.T) {
	logged := func(attrs []any) map[string]string {
		res := make(map[string]string, len(attrs))
		for _, a := range attrs {
			attr, ok := a.(slog.Attr)
			require.True(t, ok)
			res[attr.Key] = attr.Value.String()
		}
		return res
	}

	require.Nil(t, pamLogAttrs(nil))

	// Opaque session IDs report only the requesting user
	require.Equal(t, map[string]string{"pamRUser": "alice"}, logged(pamLogAttrs(&pamAuthRequest{RUser: "alice"})))

	details := &pamAuthDetails{
		User:     "alice",
		RUser:    "alice",
		Service:  "sudo",
		Cwd:      "/home/alice",
		Command:  []string{"sudo", "rm", "my file", "it's"},
		Hostname: "web1",
		Time:     time.Unix(1797578209, 0),
	}
	attrs := logged(pamLogAttrs(&pamAuthRequest{RUser: "alice", Details: details}))
	require.Equal(t, "sudo", attrs["pamService"])
	require.Equal(t, "alice", attrs["pamUser"])
	require.Equal(t, "alice", attrs["pamRUser"])
	require.Equal(t, "web1", attrs["pamHost"])
	require.Equal(t, "/home/alice", attrs["pamCwd"])
	require.Equal(t, time.Unix(1797578209, 0).String(), attrs["pamTime"])

	// Each argument is quoted, so spaces and quotes inside arguments are unambiguous
	require.Equal(t, shellQuote("sudo")+" "+shellQuote("rm")+" "+shellQuote("my file")+" "+shellQuote("it's"), attrs["pamCommand"])

	// A command line that wasn't reported, or has no arguments, is shown as such
	for _, command := range [][]string{nil, {}} {
		details.Command = command
		attrs = logged(pamLogAttrs(&pamAuthRequest{RUser: "alice", Details: details}))
		require.Equal(t, "(not reported)", attrs["pamCommand"])
	}
}

func TestSSHAgentSignsPAMAuthentications(t *testing.T) {
	srv := clienttest.NewServer(t)

	newAgent := func(serverURL string, allowPAM bool) *revaulterSSHAgent {
		flags := &sshAgentFlags{
			Server:       serverURL,
			RequestKey:   clienttest.RequestKey,
			UserID:       clienttest.UserID,
			KeyLabel:     "ssh",
			Algorithm:    protocolv2.SigningAlgES256,
			NoTrustStore: true,
			AllowPAM:     allowPAM,
		}
		err := flags.Validate()
		require.NoError(t, err)

		client, err := newCoreClient(slog.New(slog.DiscardHandler), flags, nil)
		require.NoError(t, err)

		return &revaulterSSHAgent{
			shutdown: t.Context().Done(),
			client:   client,
			flags:    flags,
			log:      slog.New(slog.DiscardHandler),
		}
	}

	a := newAgent(srv.URL, true)
	keys, err := a.List()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	key, err := ssh.ParsePublicKey(keys[0].Blob)
	require.NoError(t, err)

	data := ssh.Marshal(newTestPAMAuthRequest(key, newTestPAMSessionID("deploy", []string{"sudo", "id"})))
	sig, err := a.Sign(key, data)
	require.NoError(t, err)
	err = key.Verify(data, sig)
	require.NoError(t, err)
	require.Equal(t, "PAM auth sudo as deploy on web1", srv.LastNote())

	// Without --allow-pam, the agent refuses before sending anything to the server
	var requests atomic.Int32
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected request", http.StatusTeapot)
	}))
	t.Cleanup(refusing.Close)

	_, err = newAgent(refusing.URL, false).Sign(key, data)
	require.ErrorIs(t, err, errPAMNotAllowed)
	require.Zero(t, requests.Load())
}
