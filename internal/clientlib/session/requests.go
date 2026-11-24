package session

import (
	"context"
	"errors"

	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// PendingRequest is a fetched, verified, and decrypted request ready for approval
type PendingRequest struct {
	opened *cryptocore.OpenedRequest
	shown  cryptocore.RequestSummary
}

func (p *PendingRequest) Summary() cryptocore.RequestSummary {
	return p.shown
}

// VerificationCode returns the request's verification code, or "" for legacy requests without one
func (p *PendingRequest) VerificationCode() protocolv2.VerificationCode {
	return p.opened.VerificationCode
}

// SigningKeyID returns the derived signing key thumbprint for sign requests, or "" for other operations
func (p *PendingRequest) SigningKeyID() string {
	return p.opened.SigningKeyID
}

func (a *Account) ListRequests(ctx context.Context) ([]cryptocore.RequestSummary, error) {
	var list []cryptocore.RequestSummary
	err := a.withSession(ctx, func() error {
		var rErr error
		list, rErr = a.client.ListRequests(ctx)
		return rErr
	})
	if err != nil {
		return nil, err
	}

	return list, nil
}

// WatchRequests streams pending request updates until ctx is canceled or the stream closes
// It never triggers Secure Enclave re-authentication on 401 so background streams cannot prompt biometrics unexpectedly
func (a *Account) WatchRequests(ctx context.Context, onRequest func(item *cryptocore.RequestSummary) error) error {
	return a.withSessionNoRelogin(func(token string) error {
		return a.client.WatchRequestsWithToken(ctx, token, onRequest)
	})
}

// OpenRequest fetches shown.State, verifies it against the listed summary, and decrypts the inner payload
func (a *Account) OpenRequest(ctx context.Context, shown *cryptocore.RequestSummary) (*PendingRequest, error) {
	if shown == nil {
		return nil, errors.New("missing request")
	}

	var req *cryptocore.Request
	err := a.withSession(ctx, func() error {
		var rErr error
		req, rErr = a.client.GetRequest(ctx, shown.State)
		return rErr
	})
	if err != nil {
		return nil, err
	}

	var opened *cryptocore.OpenedRequest
	err = a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
		var rErr error
		opened, rErr = cryptocore.OpenRequest(shown, req, a.userID, keys.PrimaryKey)
		return rErr
	})
	if err != nil {
		return nil, err
	}

	return &PendingRequest{
		opened: opened,
		shown:  *shown,
	}, nil
}

// Approve verifies the currently displayed shown summary against the opened request, executes the operation, and submits the encrypted response
func (a *Account) Approve(ctx context.Context, shown *cryptocore.RequestSummary, pending *PendingRequest) error {
	if shown == nil || pending == nil || pending.opened == nil {
		return errors.New("missing request")
	}

	var approval *cryptocore.Approval
	err := a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
		var rErr error
		approval, rErr = cryptocore.Approve(shown, pending.opened, a.userID, keys.PrimaryKey)
		return rErr
	})
	if err != nil {
		return err
	}

	return a.withSession(ctx, func() error {
		return a.client.ConfirmRequest(ctx, shown.State, approval.ResponseEnvelope, approval.PublicKey)
	})
}

func (a *Account) Decline(ctx context.Context, state string) error {
	return a.withSession(ctx, func() error {
		return a.client.CancelRequest(ctx, state)
	})
}
