package mobile

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
)

func TestErrorCodes(t *testing.T) {
	tests := map[string]struct {
		err  error
		code string
	}{
		"session error":           {session.ErrPasswordRequired, ErrorCodePasswordRequired},
		"wrapped session error":   {fmt.Errorf("unlock: %w", session.ErrWrongPassword), ErrorCodeWrongPassword},
		"session wrapping API":    {fmt.Errorf("%w: %w", session.ErrDeviceLoginFailed, &api.Error{StatusCode: http.StatusUnauthorized}), ErrorCodeDeviceLoginFailed},
		"stored keys":             {&session.StoredKeysError{Problems: []string{"request public key"}}, ErrorCodeStoredKeysMismatch},
		"unauthorized":            {&api.Error{StatusCode: http.StatusUnauthorized, Message: "No session"}, ErrorCodeUnauthorized},
		"rate limited":            {&api.Error{StatusCode: http.StatusTooManyRequests}, ErrorCodeRateLimited},
		"server":                  {&api.Error{StatusCode: http.StatusConflict}, ErrorCodeServer},
		"canceled":                {context.Canceled, ErrorCodeCanceled},
		"bridged cancel callback": {bridgePlatformError(errors.New("canceled: user canceled"), nil), ErrorCodeCanceled},
		"bridged auth callback":   {bridgePlatformError(errors.New("authentication_failed: Touch ID failed"), nil), ErrorCodeAuthenticationFailed},
		"bridged keychain":        {bridgePlatformError(errors.New("item locked"), errKeychain), ErrorCodeKeychain},
		"timeout":                 {fmt.Errorf("request failed: %w", context.DeadlineExceeded), ErrorCodeTimeout},
		"other":                   {errors.New("boom"), ErrorCodeOther},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			wrapped := wrapError(tt.err)
			require.ErrorIs(t, wrapped, tt.err)

			msg := wrapped.Error()
			assert.Equal(t, tt.code, ErrorCode(msg))
			assert.Equal(t, tt.err.Error(), ErrorMessage(msg))
			assert.Equal(t, msg, wrapError(wrapped).Error())
		})
	}

	err := wrapError(nil)
	require.NoError(t, err)
	assert.Empty(t, ErrorCode("no code here"))
	assert.Empty(t, ErrorCode("unknown_code: message"))
	assert.Equal(t, "unknown_code: message", ErrorMessage("unknown_code: message"))
}

func TestDecodeJSON(t *testing.T) {
	var v struct {
		A string `json:"a"`
	}

	err := decodeJSON(`{"a":"x"}`, &v)
	require.NoError(t, err)
	assert.Equal(t, "x", v.A)

	err = decodeJSON(`{"a":"x","b":1}`, &v)
	require.ErrorContains(t, err, "unknown field")
	err = decodeJSON(`{"a":"x"} {"a":"y"}`, &v)
	require.ErrorContains(t, err, "unexpected data")
	err = decodeJSON(``, &v)
	require.Error(t, err)
}

func TestAccountStoreAdapter(t *testing.T) {
	store := &memoryAccountStore{accounts: map[string]string{}}
	adapter := accountStoreAdapter{store: store}

	state, err := adapter.Load("https://a.example.com", "u1")
	require.NoError(t, err)
	assert.Nil(t, state)

	err = adapter.Save("https://a.example.com", "u1", &session.AccountState{CredentialID: "c1", KeyHandles: []byte{1, 2}})
	require.NoError(t, err)
	state, err = adapter.Load("https://a.example.com", "u1")
	require.NoError(t, err)
	assert.Equal(t, "c1", state.CredentialID)
	assert.Equal(t, []byte{1, 2}, state.KeyHandles)

	store.accounts["https://a.example.com|u1"] = "not JSON"
	_, err = adapter.Load("https://a.example.com", "u1")
	require.ErrorContains(t, err, "invalid")

	store.accounts["https://a.example.com|u1"] = `{"credentialId":"c1"}`
	_, err = adapter.Load("https://a.example.com", "u1")
	require.ErrorContains(t, err, "incomplete")
}

type memoryAccountStore struct {
	accounts map[string]string
}

func (s *memoryAccountStore) Load(server string, userID string) (string, error) {
	return s.accounts[server+"|"+userID], nil
}

func (s *memoryAccountStore) Save(server string, userID string, stateJSON string) error {
	s.accounts[server+"|"+userID] = stateJSON
	return nil
}

func (s *memoryAccountStore) Delete(server string, userID string) error {
	delete(s.accounts, server+"|"+userID)
	return nil
}

type blockingTransport struct {
	canceled chan int64
	headers  string
}

func (b *blockingTransport) Do(request *HTTPRequest) (*HTTPResponse, error) {
	b.headers = request.HeadersJSON
	id := <-b.canceled
	if id != request.ID {
		return nil, errors.New("canceled wrong request")
	}
	return nil, errors.New("request canceled")
}

func (b *blockingTransport) Stream(request *HTTPRequest, handler LineHandler) (*HTTPResponse, error) {
	err := handler.OnLine([]byte(`{}`))
	if err != nil {
		return nil, fmt.Errorf("from Swift: %w", err)
	}
	return NewHTTPResponse(http.StatusOK, `{"Content-Type":"application/x-ndjson"}`, nil), nil
}

func (b *blockingTransport) Cancel(requestID int64) {
	b.canceled <- requestID
}

func TestTransportAdapter(t *testing.T) {
	t.Run("cancels request when context ends", func(t *testing.T) {
		inner := &blockingTransport{canceled: make(chan int64, 1)}
		adapter := &transportAdapter{transport: inner}

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		_, err := adapter.Do(ctx, &api.Request{
			Method: http.MethodGet,
			URL:    "https://revaulter.example.com/v2/auth/session",
			Header: http.Header{"Authorization": []string{"Bearer token"}},
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.JSONEq(t, `{"Authorization":"Bearer token"}`, inner.headers)
	})

	t.Run("preserves handler error across stream", func(t *testing.T) {
		adapter := &transportAdapter{transport: &blockingTransport{canceled: make(chan int64, 1)}}

		errStop := errors.New("stop")
		_, err := adapter.Stream(t.Context(), &api.Request{Method: http.MethodGet, URL: "https://revaulter.example.com/v2/api/list"}, func(line []byte) error {
			return errStop
		})
		require.Equal(t, errStop, err)
	})

	t.Run("parses response headers", func(t *testing.T) {
		adapter := &transportAdapter{transport: &blockingTransport{}}
		res, err := adapter.response(t.Context(), NewHTTPResponse(http.StatusTooManyRequests, `{"retry-after":"5"}`, []byte("slow down")), nil)
		require.NoError(t, err)
		assert.Equal(t, "5", res.Header.Get("Retry-After"))
		assert.Equal(t, []byte("slow down"), res.Body)

		_, err = adapter.response(t.Context(), NewHTTPResponse(http.StatusOK, `not JSON`, nil), nil)
		require.ErrorContains(t, err, "invalid headers")
		_, err = adapter.response(t.Context(), nil, nil)
		require.ErrorContains(t, err, "no response")
	})
}

// gobind frees the memory behind byte slice arguments when the call returns, so NewHTTPResponse must not keep the caller's slice
func TestNewHTTPResponseCopiesBody(t *testing.T) {
	body := []byte("response body")
	res := NewHTTPResponse(http.StatusOK, "{}", body)
	clear(body)
	assert.Equal(t, []byte("response body"), res.Body)

	res = NewHTTPResponse(http.StatusNoContent, "{}", nil)
	assert.Empty(t, res.Body)
}

func TestNewClient(t *testing.T) {
	_, err := NewClient(nil, nil, nil, nil)
	require.Error(t, err)
	assert.Equal(t, ErrorCodeOther, ErrorCode(err.Error()))

	client, err := NewClient(&blockingTransport{}, keyFactoryAdapterTest{}, session.NewMemoryPinStore(), &memoryAccountStore{accounts: map[string]string{}})
	require.NoError(t, err)

	err = client.SetArgon2idCost(64, 1, 1)
	require.NoError(t, err)
	err = client.SetArgon2idCost(0, 1, 1)
	require.Error(t, err)
	err = client.SetArgon2idCost(64, 1, 300)
	require.Error(t, err)

	_, err = client.Open("https://revaulter.example.com", "u1")
	require.Error(t, err)
	assert.Equal(t, ErrorCodeNoAccount, ErrorCode(err.Error()))
}

type keyFactoryAdapterTest struct{}

func (keyFactoryAdapterTest) CreateKeys() ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (keyFactoryAdapterTest) LoadKeys(handles []byte) (DeviceKeys, error) {
	return nil, errors.New("not implemented")
}

func (keyFactoryAdapterTest) DeleteKeys(handles []byte) error {
	return nil
}

func TestFormatAnchorFingerprint(t *testing.T) {
	formatted, err := FormatAnchorFingerprint(strings.Repeat("ab", 32))
	require.NoError(t, err)
	assert.Contains(t, formatted, "ABAB ABAB ABAB ABAB\n")

	_, err = FormatAnchorFingerprint("not-hex")
	require.Error(t, err)
}

// TestExportedSymbolsAreBindable catches exported declarations that gobind silently drops without emitting a skipped comment
func TestExportedSymbolsAreBindable(t *testing.T) {
	fset := token.NewFileSet()
	dirEntries, err := os.ReadDir(".")
	require.NoError(t, err)

	var files []*ast.File
	for _, entry := range dirEntries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, pErr := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, pErr)
		files = append(files, parsed)
	}
	require.NotEmpty(t, files)

	cfg := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	pkg, err := cfg.Check("github.com/italypaleale/revaulter/client/lib/mobile", fset, files, nil)
	require.NoError(t, err)

	isBindableType := func(typ types.Type) bool {
		switch u := typ.(type) {
		case *types.Basic:
			switch u.Kind() {
			case types.Bool, types.String, types.Int, types.Int8, types.Int16, types.Int32, types.Int64, types.Float32, types.Float64:
				return true
			}
			return false
		case *types.Slice:
			elem, ok := u.Elem().(*types.Basic)
			return ok && elem.Kind() == types.Byte
		case *types.Pointer:
			named, ok := u.Elem().(*types.Named)
			if !ok || named.Obj().Pkg() != pkg || !named.Obj().Exported() {
				return false
			}
			_, isStruct := named.Underlying().(*types.Struct)
			return isStruct
		case *types.Named:
			if u.Obj().Name() == "error" && u.Obj().Pkg() == nil {
				return true
			}
			if u.Obj().Pkg() != pkg || !u.Obj().Exported() {
				return false
			}
			_, isIface := u.Underlying().(*types.Interface)
			return isIface
		default:
			return false
		}
	}

	checkSig := func(name string, sig *types.Signature) {
		assert.Zero(t, sig.TypeParams().Len(), "%s must not be generic", name)
		assert.False(t, sig.Variadic(), "%s must not be variadic", name)
		for p := range sig.Params().Variables() {
			assert.True(t, isBindableType(p.Type()), "%s parameter %q (%s) is not gomobile-bindable", name, p.Name(), p.Type())
		}
		resLen := sig.Results().Len()
		assert.LessOrEqual(t, resLen, 2, "%s has too many return values", name)
		switch resLen {
		case 2:
			assert.Equal(t, "error", sig.Results().At(1).Type().String(), "%s second return must be error", name)
			assert.True(t, isBindableType(sig.Results().At(0).Type()), "%s return (%s) is not gomobile-bindable", name, sig.Results().At(0).Type())
		case 1:
			assert.True(t, isBindableType(sig.Results().At(0).Type()), "%s return (%s) is not gomobile-bindable", name, sig.Results().At(0).Type())
		}
	}

	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}

		switch o := obj.(type) {
		case *types.Const:
			_, ok := o.Type().(*types.Basic)
			assert.True(t, ok, "const %s must have basic type", name)
		case *types.Func:
			sig, ok := o.Type().(*types.Signature)
			require.True(t, ok)
			checkSig(name, sig)
		case *types.TypeName:
			assert.False(t, o.IsAlias(), "type %s must not be an alias (gobind drops aliases)", name)
			switch u := o.Type().Underlying().(type) {
			case *types.Struct:
				for f := range u.Fields() {
					if f.Exported() {
						assert.True(t, isBindableType(f.Type()), "field %s.%s (%s) is not gomobile-bindable", name, f.Name(), f.Type())
					}
				}
				mset := types.NewMethodSet(types.NewPointer(o.Type()))
				for sel := range mset.Methods() {
					m := sel.Obj()
					if m.Exported() {
						sig, ok := m.Type().(*types.Signature)
						require.True(t, ok)
						checkSig(name+"."+m.Name(), sig)
					}
				}
			case *types.Interface:
				for m := range u.Methods() {
					assert.True(t, m.Exported(), "interface %s has unexported method %s (gobind drops it)", name, m.Name())
					sig, ok := m.Type().(*types.Signature)
					require.True(t, ok)
					checkSig(name+"."+m.Name(), sig)
				}
			default:
				t.Errorf("exported type %s has unsupported underlying type %T (gobind silently drops it)", name, u)
			}
		default:
			t.Errorf("unexpected exported symbol %s (%T)", name, obj)
		}
	}
}
