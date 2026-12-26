package ech

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/ech/echparser"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/quic-go"
	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
)

// RFC 9849, Section 6.1.6: when the server rejects ECH it completes the handshake with
// ClientHelloOuter, authenticating as the public_name of the ECHConfig the client used,
// and may send retry_configs. The client verifies the server certificate for that
// public_name, aborts the connection with "ech_required" and may retry with retry_configs.
// Both metacubex/tls and metacubex/utls return ECHRejectionError after the whole
// handshake (CertificateVerify and Finished included) has been checked, so retry_configs
// read from that error are authenticated by the server's handshake.

// retryConfigsUpdatedError marks a handshake error after which a new ECHConfigList was
// learned from retry_configs, so dialing again is expected to succeed.
type retryConfigsUpdatedError struct {
	error
}

func (e *retryConfigsUpdatedError) Unwrap() error {
	return e.error
}

// retriedError marks the error of a dial that was already retried after retry_configs were
// received, so that callers further up (proxy groups, relays) do not dial yet again.
type retriedError struct {
	error
}

func (e *retriedError) Unwrap() error {
	return e.error
}

// IsRetryConfigsUpdated reports whether err comes from a handshake whose ECH config was
// rejected by the server and replaced from the server's retry_configs, and the dial was
// not retried yet. Dialing again uses the new config.
func IsRetryConfigsUpdated(err error) bool {
	var retried *retriedError
	if errors.As(err, &retried) {
		return false
	}
	var updated *retryConfigsUpdatedError
	return errors.As(err, &updated)
}

// RetryOnRejection calls dial, and once more if it failed because the server rejected the
// ECH config and sent a new one in retry_configs, so that the first connection after the
// server changed its ECH keys does not fail. The handshake that failed sent no application
// data, so dialing again is safe.
func RetryOnRejection[T any](ctx context.Context, dial func() (T, error)) (T, error) {
	conn, err := dial()
	if err == nil || !IsRetryConfigsUpdated(err) || ctx.Err() != nil {
		return conn, err
	}
	// conn is not to be used, nor closed: some adapters return a wrapper of a nil connection
	log.Infoln("[ECH] dialing again with the ECH config from retry_configs")
	conn, err = dial()
	if err != nil {
		err = &retriedError{err}
	}
	return conn, err
}

// HandleHandshakeError looks at the error of a metacubex/tls handshake (TCP or QUIC)
// whose tlsConfig was prepared by ClientHandle. If the server rejected ECH and sent
// retry_configs, they replace this node's ECH config for tlsConfig.ServerName.
// It returns err, wrapped so that IsRetryConfigsUpdated reports true in that case.
func (cfg *Config) HandleHandshakeError(tlsConfig *tls.Config, err error) error {
	if cfg == nil || err == nil || tlsConfig == nil {
		return err
	}
	var rejection *tls.ECHRejectionError
	if !errors.As(err, &rejection) {
		return err
	}
	// metacubex/tls has verified the server certificate against the public_name of the
	// ECHConfig in use (RootCAs only, InsecureSkipVerify and custom verifiers are not used)
	// before returning ECHRejectionError.
	return cfg.handleRejection(tlsConfig.ServerName, tlsConfig.EncryptedClientHelloConfigList, rejection.RetryConfigList, err)
}

// HandshakeUTLS runs the handshake of conn, whose tlsConfig was prepared by ClientHandleUTLS, and
// handles its error like HandleHandshakeError.
func (cfg *Config) HandshakeUTLS(ctx context.Context, tlsConfig *tlsC.Config, conn *tlsC.UConn) error {
	if cfg == nil {
		return conn.HandshakeContext(ctx)
	}
	// With ECH, the ALPN in the outer ClientHello is the one of the fingerprint (h2, http/1.1),
	// but utls records tlsConfig.NextProtos, which is only sent in the inner one. A server that
	// rejects ECH answers the outer one, usually with h2: utls would then fail for a protocol it
	// thinks it has not offered, before it gets to retry_configs. So record what is sent. The
	// inner ClientHello is not made from this, and is what counts if ECH is accepted.
	if err := conn.BuildHandshakeState(); err != nil {
		return err
	}
	for _, extension := range conn.Extensions {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			conn.HandshakeState.Hello.AlpnProtocols = alpn.AlpnProtocols
		}
	}
	return cfg.handleHandshakeErrorUTLS(tlsConfig, conn, conn.HandshakeContext(ctx))
}

// handleHandshakeErrorUTLS is HandleHandshakeError for utls. conn is the connection the
// handshake was run on.
func (cfg *Config) handleHandshakeErrorUTLS(tlsConfig *tlsC.Config, conn *tlsC.UConn, err error) error {
	if cfg == nil || err == nil || tlsConfig == nil {
		return err
	}
	var rejection *utls.ECHRejectionError
	if !errors.As(err, &rejection) {
		return err
	}
	// utls cannot verify the server certificate in EncryptedClientHelloRejectionVerify (see
	// utlsRejectionVerify), so do it here before trusting anything about the rejection.
	verifyErr := errors.New("no connection to verify the server certificate")
	if conn != nil {
		state := conn.ConnectionState()
		verifyErr = verifyRejectionCertificate(state.PeerCertificates, state.ServerName, tlsConfig.EncryptedClientHelloConfigList, tlsConfig.RootCAs, configTime(tlsConfig.Time))
	}
	if verifyErr != nil {
		log.Warnln("[ECH] %s: server rejected ECH, ignoring it: %v", tlsConfig.ServerName, verifyErr)
		return err
	}
	return cfg.handleRejection(tlsConfig.ServerName, tlsConfig.EncryptedClientHelloConfigList, rejection.RetryConfigList, err)
}

// HandleQUICDial is HandleHandshakeError for QUIC connections, given the result of dialing
// with tlsConfig. With 0-RTT dialing (DialEarly) the handshake can still be running when
// the connection is returned; its result is then watched in the background, so that a
// rejection updates the config for later connections.
func (cfg *Config) HandleQUICDial(tlsConfig *tls.Config, conn *quic.Conn, err error) error {
	if cfg == nil || tlsConfig == nil {
		return err
	}
	if err != nil {
		return cfg.HandleHandshakeError(tlsConfig, err)
	}
	if conn == nil || len(tlsConfig.EncryptedClientHelloConfigList) == 0 {
		return nil
	}
	select {
	case <-conn.HandshakeComplete():
		return nil
	default:
	}
	handshakeConfig := &tls.Config{ // tlsConfig may be reused and changed by the caller
		ServerName:                     tlsConfig.ServerName,
		EncryptedClientHelloConfigList: tlsConfig.EncryptedClientHelloConfigList,
	}
	go func() {
		select {
		case <-conn.HandshakeComplete():
		case <-conn.Context().Done():
			_ = cfg.HandleHandshakeError(handshakeConfig, context.Cause(conn.Context()))
		}
	}()
	return nil
}

// RetryConfigsUpdated marks err as the error of a dial that is worth making again, since the
// ECH config to use has changed since it was made. Clients that set up ECH on their own
// (naive) use it when they find out about the change otherwise than by HandleHandshakeError.
func RetryConfigsUpdated(err error) error {
	if err == nil || IsRetryConfigsUpdated(err) {
		return err
	}
	return &retryConfigsUpdatedError{err}
}

// handleRejection updates the table after the server, whose certificate was verified, rejected
// usedConfigList and sent retryConfigList.
func (cfg *Config) handleRejection(serverName string, usedConfigList, retryConfigList []byte, err error) error {
	source := usedConfigList
	if s, ok := cfg.usedSources().Get(usedConfig{serverName, string(usedConfigList)}); ok {
		source = s
	}
	key := cfg.retryConfigsKey(serverName, source)

	var reason string
	configs, configErr := usableConfigs(retryConfigList, cfg.BoringSSL)
	switch {
	case len(retryConfigList) == 0:
		reason = "no retry_configs sent, the server may have disabled ECH"
	case configErr != nil:
		reason = "ignoring retry_configs: " + configErr.Error()
	case bytes.Equal(retryConfigList, usedConfigList):
		reason = "the server sent back the same ECH config as retry_configs"
	}
	if reason != "" {
		// Never fall back to a connection with the real server name in plaintext SNI.
		log.Warnln("[ECH] %s: server rejected ECH, not falling back to plaintext SNI: %s", serverName, reason)
		if bytes.Equal(loadRetryConfigs(key), usedConfigList) {
			storeRetryConfigs(key, nil) // use the source again at the next connection
		}
		return err
	}

	if storeRetryConfigs(key, bytes.Clone(retryConfigList)) {
		// concurrent rejections of the same old config report the same retry_configs: log once
		log.Warnln("[ECH] %s: ECH config rejected by server, updated from retry_configs (%s), new ech-opts config: %s",
			serverName, describeConfigs(configs), base64.StdEncoding.EncodeToString(retryConfigList))
	}
	return &retryConfigsUpdatedError{err}
}

func describeConfigs(configs []echparser.ECHConfig) string {
	descriptions := make([]string, 0, len(configs))
	for _, config := range configs {
		descriptions = append(descriptions, fmt.Sprintf("config_id: 0x%02x, public_name: %s", config.ConfigID, config.PublicName))
	}
	return strings.Join(descriptions, "; ")
}

// utlsRejectionVerify replaces the verification utls does when ECH is rejected.
// utls verifies against tlsConfig.ServerName (the inner, protected name), while RFC 9849
// requires the public_name of the ECHConfig; a server that rejects ECH, like Cloudflare,
// presents a certificate for the public_name, so the handshake would fail with a certificate
// error and retry_configs would never reach us.
func utlsRejectionVerify(tlsConfig *tlsC.Config) func(tlsC.ConnectionState) error {
	echConfigList := tlsConfig.EncryptedClientHelloConfigList
	roots := tlsConfig.RootCAs
	timeFn := tlsConfig.Time
	return func(state tlsC.ConnectionState) error {
		if len(state.PeerCertificates) > 0 {
			return verifyRejectionCertificate(state.PeerCertificates, state.ServerName, echConfigList, roots, configTime(timeFn))
		}
		// This version of utls calls EncryptedClientHelloRejectionVerify before it records the
		// peer certificates, so they cannot be verified here.
		if state.Version != tlsC.VersionTLS13 {
			// Only a TLS 1.3 handshake is aborted on rejection; utls offers nothing older with ECH,
			// this only guards against that changing.
			return errors.New("tls: ECH rejected by a server using TLS < 1.3")
		}
		// In TLS 1.3 a rejected handshake always ends with ECHRejectionError and the connection
		// is never used, and retry_configs are only trusted after HandshakeUTLS has
		// verified the certificate. The handshake still checks CertificateVerify and Finished.
		return nil
	}
}

// verifyRejectionCertificate verifies the server certificate presented when ECH is rejected,
// for serverName, which must be the public_name of one of the configs in echConfigList.
func verifyRejectionCertificate(certs []*x509.Certificate, serverName string, echConfigList []byte, roots *x509.CertPool, now time.Time) error {
	if len(certs) == 0 {
		return errors.New("server sent no certificate")
	}
	configs, err := echparser.ParseECHConfigList(echConfigList)
	if err != nil {
		return fmt.Errorf("parse ECH config: %w", err)
	}
	isPublicName := false
	for _, config := range configs {
		if serverName != "" && string(config.PublicName) == serverName {
			isPublicName = true
			break
		}
	}
	if !isPublicName {
		return fmt.Errorf("server name %q is not the public name of the ECH config", serverName)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		CurrentTime:   now,
		DNSName:       serverName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err = certs[0].Verify(opts); err != nil {
		return fmt.Errorf("verify certificate for public name %q: %w", serverName, err)
	}
	return nil
}

func configTime(timeFn func() time.Time) time.Time {
	if timeFn != nil {
		return timeFn()
	}
	return time.Now()
}
