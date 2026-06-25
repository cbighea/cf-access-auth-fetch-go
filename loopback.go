package cfaccess

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

type loopbackServer struct {
	server      *http.Server
	redirectURI string
	codeCh      chan string
	errCh       chan error
}

func startLoopbackServer(ctx context.Context, expectedState string) (*loopbackServer, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	loopback := &loopbackServer{
		redirectURI: "http://" + listener.Addr().String() + "/callback",
		codeCh:      make(chan string, 1),
		errCh:       make(chan error, 1),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if code == "" || r.URL.Query().Get("state") != expectedState {
			err := r.URL.Query().Get("error")
			if err == "" {
				err = "authorization callback did not include a valid code and state"
			}
			http.Error(w, "Authentication failed.", http.StatusBadRequest)
			loopback.errCh <- &OAuthError{Message: err}
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Authentication complete. You may close this window."))
		loopback.codeCh <- code
	})
	loopback.server = &http.Server{Handler: mux}
	go func() {
		if err := loopback.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			loopback.errCh <- err
		}
	}()
	go func() {
		<-ctx.Done()
		_ = loopback.close(context.Background())
	}()
	return loopback, nil
}

func (s *loopbackServer) waitForCode(ctx context.Context) (string, error) {
	select {
	case code := <-s.codeCh:
		return code, nil
	case err := <-s.errCh:
		return "", err
	case <-time.After(5 * time.Minute):
		return "", &OAuthError{Message: "timed out waiting for OAuth callback"}
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (s *loopbackServer) close(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}
