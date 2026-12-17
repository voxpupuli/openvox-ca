// Copyright (C) 2026 Trevor Vaughan
// Copyright (C) 2026 Vox Pupuli and contributors
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

// openvox-ca-ctl is an operator management CLI for the openvox-ca server.
//
// Usage:
//
//	openvox-ca-ctl [global-flags] <subcommand> [subcommand-flags]
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/voxpupuli/openvox-ca/internal/ca"
	"github.com/voxpupuli/openvox-ca/internal/cliusage"
	"github.com/voxpupuli/openvox-ca/internal/storage"
	"github.com/voxpupuli/openvox-ca/internal/version"
)

// ---------- global state (set by persistent flags / config) ----------

var (
	globalServerURL  string
	globalCACert     string
	globalClientCert string
	globalClientKey  string
	globalVerbose    bool
	globalInsecure   bool
	globalConfigFile string
)

// ---------- HTTP client ----------

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

// newTLSConfig builds the client TLS configuration from the resolved global
// flags, writing the operator-facing notice about the chosen server
// verification mode to notices.
//
// --ca-cert takes precedence over --insecure: an explicitly supplied trust
// anchor is never downgraded to "verify nothing".
//
// Against a plain http:// server URL it writes no notice at all. No handshake
// happens there -- newClient refuses redirects, so the server cannot move the
// request onto TLS -- and neither --ca-cert nor --insecure changes anything. A
// line advising one of them would be false on every invocation, which trains
// an operator to skip the advisory lines that do matter. The configuration is
// still built and its errors still returned, so a broken ctl.yaml fails the
// same way whichever scheme it is used with.
func newTLSConfig(notices io.Writer) (*tls.Config, error) {
	tlsCfg := &tls.Config{}
	plainHTTP := isPlainHTTP(globalServerURL)
	if plainHTTP {
		notices = io.Discard
	}

	if globalCACert != "" {
		caCertPEM, err := os.ReadFile(globalCACert)
		if err != nil {
			return nil, fmt.Errorf("reading --ca-cert %s: %w", globalCACert, err)
		}
		// SECURITY: AppendCertsFromPEM loads every certificate in the file, so
		// a bundle (root plus intermediates, as Puppet's ca_crt.pem often is)
		// is trusted in full, and it reports whether anything was loaded at
		// all. Decoding only the first block instead would silently produce an
		// empty or partial trust anchor whose only symptom is an opaque
		// handshake failure much later. It returns false for two causes — no
		// PEM certificate block, and none that parses — so the message names
		// both rather than sending the operator after the wrong one.
		// NIST 800-53: SC-8 (Transmission Confidentiality and Integrity)
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCertPEM) {
			return nil, fmt.Errorf("parsing --ca-cert %s: contains no usable certificates "+
				"(no PEM certificate block, or none that parses)", globalCACert)
		}
		tlsCfg.RootCAs = pool
		if globalInsecure {
			// The operator asked for both. Say which one won, since the
			// losing flag was typed deliberately and its absence of effect is
			// otherwise invisible.
			_, _ = fmt.Fprintln(notices, "NOTE: --ca-cert supplied; --insecure ignored and the server "+
				`certificate will still be verified (pass --ca-cert="" to drop a configured trust anchor)`)
		}
	} else if globalInsecure {
		// SECURITY: Operator explicitly opted in to skip TLS verification.
		// NIST 800-53: SC-8 (Transmission Confidentiality and Integrity)
		// The notice is advisory; a failed write to stderr must not stop the
		// command, and the slog line below carries the same warning.
		_, _ = fmt.Fprintln(notices, "WARNING: --insecure specified; TLS server certificate will NOT be verified (vulnerable to MITM)")
		if !plainHTTP {
			slog.Warn("TLS server verification disabled", "server", globalServerURL)
		}
		//nolint:gosec // G402: only on the operator's explicit --insecure, which the warning above announces
		tlsCfg.InsecureSkipVerify = true
	} else {
		// SECURITY: Neither --ca-cert nor --insecure provided. Use the system
		// trust store (tlsCfg.RootCAs = nil). If the CA uses a self-signed cert
		// not in the system store, the connection will fail with a clear error,
		// which is the safe default.
		// NIST 800-53: SC-8 (Transmission Confidentiality and Integrity)
		// Advisory notice; a failed write to stderr must not stop the command.
		_, _ = fmt.Fprintln(notices, "NOTE: --ca-cert not provided; using system trust store for TLS verification. "+
			"If the server uses a self-signed CA certificate, provide --ca-cert or use --insecure.")
	}

	// SECURITY: Enforce TLS 1.3 minimum to prevent protocol downgrade attacks.
	// NIST 800-53: SC-8 (Transmission Confidentiality and Integrity)
	tlsCfg.MinVersion = tls.VersionTLS13

	switch {
	case globalClientCert != "" && globalClientKey != "":
		cert, err := tls.LoadX509KeyPair(globalClientCert, globalClientKey)
		if err != nil {
			return nil, fmt.Errorf("loading --client-cert/--client-key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	case globalClientCert != "":
		// SECURITY: Half a key pair cannot authenticate. Say so now rather
		// than presenting no client certificate and leaving the operator to
		// diagnose a server-side mTLS rejection. Name the half that arrived
		// and every source it could have come from: the operator has often
		// typed neither flag, and the value came from ctl.yaml or the
		// environment.
		return nil, fmt.Errorf("--client-cert %s given without --client-key "+
			"(also settable as client_cert/client_key in the config file, or "+
			"OPENVOX_CA_CTL_CLIENT_CERT/OPENVOX_CA_CTL_CLIENT_KEY); both are required for mTLS",
			globalClientCert)
	case globalClientKey != "":
		return nil, fmt.Errorf("--client-key %s given without --client-cert "+
			"(also settable as client_cert/client_key in the config file, or "+
			"OPENVOX_CA_CTL_CLIENT_CERT/OPENVOX_CA_CTL_CLIENT_KEY); both are required for mTLS",
			globalClientKey)
	}

	return tlsCfg, nil
}

// isPlainHTTP reports whether serverURL names a plain-HTTP server, to which no
// TLS configuration applies. An unparseable URL counts as not plain, so its
// notices are kept; the request then fails on the URL itself.
func isPlainHTTP(serverURL string) bool {
	u, err := url.Parse(serverURL)
	return err == nil && u.Scheme == "http"
}

func newClient() (*Client, error) {
	tlsCfg, err := newTLSConfig(os.Stderr)
	if err != nil {
		return nil, err
	}

	return &Client{
		BaseURL: strings.TrimRight(globalServerURL, "/"),
		HTTPClient: &http.Client{
			Transport:     &http.Transport{TLSClientConfig: tlsCfg},
			Timeout:       30 * time.Second,
			CheckRedirect: refuseRedirect,
		},
	}, nil
}

// refuseRedirect stops the client following any redirect. Nothing the CLI
// asks for should answer with one, and following it would carry the request
// -- its body, the TLS settings and the client certificate -- to whatever host
// the server named, under the trust the operator chose for --server-url. That
// includes an http:// URL upgraded to https, where --insecure would then skip
// verification with no warning, since none is written for plain HTTP.
//
// The target is quoted, because the server chose it.
func refuseRedirect(req *http.Request, _ []*http.Request) error {
	return fmt.Errorf("the server redirected to %q, and openvox-ca-ctl does not follow redirects; "+
		"set --server-url to the server itself", req.URL.Redacted())
}

func (c *Client) do(method, path string, body []byte) (int, []byte, error) {
	url := c.BaseURL + path
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	return resp.StatusCode, respBody, err
}

func (c *Client) get(path string) (int, []byte, error) {
	return c.do("GET", path, nil)
}

func (c *Client) put(path string, body []byte) (int, []byte, error) {
	return c.do("PUT", path, body)
}

func (c *Client) delete(path string) (int, []byte, error) {
	return c.do("DELETE", path, nil)
}

func (c *Client) post(path string, body []byte) (int, []byte, error) {
	return c.do("POST", path, body)
}

// ---------- helpers ----------

// Exit statuses. They follow puppetserver ca (openvoxserver-ca), where 1 means
// the command failed and 24 means there was nothing for it to act on, so that a
// script ported from it keeps telling "did nothing" apart from both "did it"
// and "failed". docs/operator-cli.md publishes the table.
const (
	exitFailure     = 1
	exitNothingToDo = 24
)

// exitError carries an exit status other than exitFailure out of Execute,
// alongside the error cobra prints.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

// exitStatus maps the error Execute returned to the process exit status.
func exitStatus(err error) int {
	if err == nil {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	return exitFailure
}

// checkHTTP turns a non-2xx response into an error naming the request.
//
// %q on the body, for the same reason as the import summary below: it is
// chosen entirely by the server, and cobra prints a returned error straight to
// stderr (nothing here sets SilenceErrors), so it
// reaches an operator's terminal unescaped. TrimSpace removes only leading and
// trailing whitespace, so an embedded CR or LF would survive it and could
// fabricate a reassuring second line after a failed operation -- against a
// hostile or MITM'd server, which the CLI's own --insecure warning admits is a
// case worth considering. This is the sink with the least provenance of any in
// the CLI, so it is quoted rather than enumerated as an exception.
func checkHTTP(code int, body []byte, method, path string) error {
	if code >= 200 && code < 300 {
		return nil
	}
	return fmt.Errorf("HTTP %d on %s %s: %q", code, method, path, strings.TrimSpace(string(body)))
}

// certnamePath appends certname to route as a single path segment, refusing a
// certname the server would refuse anyway. Every request path that carries a
// certname goes through here, so a new subcommand cannot forget either half.
//
// ca.ValidateSubject is the check the server applies to every name it looks
// up, so this refuses what any route would, only before anything is sent. The
// server also refuses, when it issues or imports, a name ending in '.' or '-'
// (ca.ValidateNewSubject); that is left to its answer, so that clean and
// revoke can still reach such a name through here. A "/" or ".." would
// otherwise reach the server's router, which cleans the path and redirects the
// request to a different route rather than to the server's own validation. It
// also guards generate's key file name, which is built from the same certname.
// Today every name it accepts is made of unreserved characters, so the escape
// is the identity; it is here so that a wider subject syntax still yields one
// segment rather than a different route. The one name it passes that the
// router still redirects is ".", which ValidateSubject accepts on the server
// too; it is left to the server's answer rather than refused here alone.
func certnamePath(route, certname string) (string, error) {
	if err := ca.ValidateSubject(certname); err != nil {
		return "", fmt.Errorf("--certname: %w", err)
	}
	return route + url.PathEscape(certname), nil
}

// quoteNames renders a list of names the server returned, each quoted, for the
// same reason as the import summary: the list is decoded from the response
// body, so the server chooses its contents rather than the operator. Quoting
// per element rather than the joined string keeps the separator meaningful --
// "a", "b" rather than "a, b", which would read as a single name containing a
// comma. Printing is all that happens to them: none reaches a request path or
// a file name, so none needs certnamePath.
func quoteNames(names []string) string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = strconv.Quote(name)
	}
	return strings.Join(quoted, ", ")
}

// onlyRequested reports whether the server holds nothing for certname but a
// request waiting to be signed, which is what makes a refused revocation
// "nothing to do" rather than a failure.
//
// It asks rather than reading it off the 409 that prompted the question. Puppet
// Server answers a revocation 409 for this case alone, so puppetserver ca maps
// every 409 to 24; openvox-ca answers 409 as well when the stored CRL was not
// signed by its CA certificate, and there no revocation can be recorded at all.
// Telling the two apart by the body would bind the CLI to the server's wording.
// Anything short of a clean "requested" -- a failed request, another state, a
// body that does not parse -- leaves the revocation a failure.
func onlyRequested(c *Client, certname string) bool {
	path, err := certnamePath("/puppet-ca/v1/certificate_status/", certname)
	if err != nil {
		return false
	}
	code, body, err := c.get(path)
	if err != nil || code != http.StatusOK {
		return false
	}
	var status struct {
		State string `json:"state"`
	}
	return json.Unmarshal(body, &status) == nil && status.State == "requested"
}

func printTable(rows [][2]string) {
	w := 0
	for _, r := range rows {
		if len(r[0]) > w {
			w = len(r[0])
		}
	}
	for _, r := range rows {
		fmt.Printf("%-*s  %s\n", w, r[0], r[1])
	}
}

// ---------- subcommand constructors ----------

func newListCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List pending (or all) certificate requests",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}

			path := "/puppet-ca/v1/certificate_statuses/all"
			if !all {
				path += "?state=requested"
			}

			code, body, err := c.get(path)
			if err != nil {
				return err
			}
			if err := checkHTTP(code, body, "GET", path); err != nil {
				return err
			}

			var statuses []struct {
				Name  string `json:"name"`
				State string `json:"state"`
			}
			if err := json.Unmarshal(body, &statuses); err != nil {
				return fmt.Errorf("could not parse response: %w", err)
			}

			if len(statuses) == 0 {
				fmt.Println("(no certificates)")
				return nil
			}
			// Quoted here rather than in printTable: the name is whatever the
			// server returned, and quoting before the row means printTable's
			// width calculation counts the quotes, so the columns still line
			// up. An earlier version of this change claimed the table could
			// not be quoted without wrecking the alignment; reading printTable
			// shows that is false, and the claim is gone with it.
			rows := make([][2]string, len(statuses))
			for i, s := range statuses {
				rows[i] = [2]string{strconv.Quote(s.Name), s.State}
			}
			printTable(rows)
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "List all certs (default: only pending CSRs)")
	return cmd
}

func newSignCmd() *cobra.Command {
	var certname string
	var all bool
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Sign a pending CSR (or --all)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}

			if all {
				code, body, err := c.post("/puppet-ca/v1/sign/all", nil)
				if err != nil {
					return err
				}
				if err := checkHTTP(code, body, "POST", "/puppet-ca/v1/sign/all"); err != nil {
					return err
				}
				var result struct {
					Signed        []string `json:"signed"`
					NoCSR         []string `json:"no-csr"`
					SigningErrors []string `json:"signing-errors"`
				}
				if err := json.Unmarshal(body, &result); err != nil {
					return fmt.Errorf("parse error: %w", err)
				}
				if len(result.Signed) > 0 {
					fmt.Printf("Signed: %s\n", quoteNames(result.Signed))
				}
				// As puppetserver ca decides it: any request left unsigned is a
				// failure, even beside some that were signed, and only a run
				// that found nothing at all to sign is "nothing to do". Both
				// lists used to be ignored, so a run in which policy refused
				// every request printed "Signed: (none)" and exited 0.
				var problems []string
				if len(result.SigningErrors) > 0 {
					problems = append(problems, "could not sign "+quoteNames(result.SigningErrors)+
						" (the server log has the reason)")
				}
				if len(result.NoCSR) > 0 {
					problems = append(problems, "no certificate request found for "+quoteNames(result.NoCSR))
				}
				switch {
				case len(problems) > 0:
					return errors.New(strings.Join(problems, "; "))
				case len(result.Signed) == 0:
					return &exitError{code: exitNothingToDo,
						err: errors.New("no certificate requests are waiting to be signed")}
				}
				return nil
			}

			path, err := certnamePath("/puppet-ca/v1/certificate_status/", certname)
			if err != nil {
				return err
			}
			body, _ := json.Marshal(map[string]string{"desired_state": "signed"})
			code, respBody, err := c.put(path, body)
			if err != nil {
				return err
			}
			if err := checkHTTP(code, respBody, "PUT", path); err != nil {
				return err
			}
			fmt.Printf("Signed %s\n", certname)
			return nil
		},
	}
	cmd.Flags().StringVar(&certname, "certname", "", "Subject name to sign")
	cmd.Flags().BoolVar(&all, "all", false, "Sign all pending CSRs")
	// Exclusive as well as one-required: with both, --all used to win and
	// --certname was dropped without a word. puppetserver ca refuses the pair.
	cmd.MarkFlagsOneRequired("certname", "all")
	cmd.MarkFlagsMutuallyExclusive("certname", "all")
	return cmd
}

func newRevokeCmd() *cobra.Command {
	var (
		certname string
		serial   string
		force    bool
	)
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke a certificate, by subject name or by serial number",
		Long: `Revoke a certificate.

With --certname, the certificate revoked is the one most recently issued for
that name. With --serial, it is that exact certificate, whether or not a newer
one has since been issued for the same name — which is the only way to retire a
superseded certificate, since asking for the subject would revoke its live
replacement instead.

A serial that is still the certificate stored for its subject is refused, since
--certname already covers that case and a mistyped digit should not take a
working node offline. Pass --force when retiring a live certificate by serial is
what you meant.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}

			var (
				path    string
				body    []byte
				subject string
			)
			// Keyed on whether the flag was given, not on whether its value is
			// non-empty. cobra's flag-group checks key on Changed, so
			// `--serial ""` satisfies them; branching on the value instead sent
			// it down the by-NAME path as PUT /certificate_status/ with an empty
			// certname — silently addressing a different route, which is the one
			// thing the escaping below exists to prevent — and dropped --force
			// on the way. Refused here so the operator is told, rather than
			// having the server answer 404 for a path with no serial in it.
			if cmd.Flags().Changed("serial") {
				if strings.TrimSpace(serial) == "" {
					return fmt.Errorf("--serial requires a serial number")
				}
				// Escaped because the value is operator-typed: an embedded "/"
				// would otherwise silently address a different route rather
				// than reaching the server's own serial validation.
				path = "/puppet-ca/v1/certificate_status_by_serial/" + url.PathEscape(serial)
				body, _ = json.Marshal(map[string]any{"desired_state": "revoked", "force": force})
				subject = "serial " + serial
			} else {
				if path, err = certnamePath("/puppet-ca/v1/certificate_status/", certname); err != nil {
					return err
				}
				body, _ = json.Marshal(map[string]string{"desired_state": "revoked"})
				subject = certname
			}

			code, respBody, err := c.put(path, body)
			if err != nil {
				return err
			}
			if err := checkHTTP(code, respBody, "PUT", path); err != nil {
				// On the by-serial path certname is empty, and onlyRequested
				// refuses it before sending anything, so a 409 there stays 1.
				if code == http.StatusConflict && onlyRequested(c, certname) {
					return &exitError{code: exitNothingToDo, err: err}
				}
				return err
			}
			fmt.Printf("Revoked %s\n", subject)
			return nil
		},
	}
	cmd.Flags().StringVar(&certname, "certname", "", "Subject name to revoke (revokes its most recent certificate)")
	cmd.Flags().StringVar(&serial, "serial", "", "Hexadecimal serial number of the exact certificate to revoke")
	cmd.Flags().BoolVar(&force, "force", false, "With --serial, revoke even if it is the certificate currently stored for its subject")
	cmd.MarkFlagsMutuallyExclusive("certname", "serial")
	cmd.MarkFlagsOneRequired("certname", "serial")
	// --force only means anything on the by-serial path: the by-name path has no
	// guard for it to override, so accepting it there would imply one exists.
	cmd.MarkFlagsMutuallyExclusive("certname", "force")
	return cmd
}

func newReissueCRLCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "reissue-crl",
		Short: "Re-sign the CRL with a fresh validity window (preserves all revocations)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}

			path := "/puppet-ca/v1/certificate_revocation_list/ca"
			code, respBody, err := c.put(path, nil)
			if err != nil {
				return err
			}
			if err := checkHTTP(code, respBody, "PUT", path); err != nil {
				return err
			}
			fmt.Println("Reissued CRL")
			return nil
		},
	}
	return cmd
}

func newCleanCmd() *cobra.Command {
	var certname string
	cmd := &cobra.Command{
		Use:   "clean",
		Short: "Revoke and delete a certificate/CSR",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}

			path, err := certnamePath("/puppet-ca/v1/certificate_status/", certname)
			if err != nil {
				return err
			}
			code, respBody, err := c.delete(path)
			if err != nil {
				return err
			}
			if err := checkHTTP(code, respBody, "DELETE", path); err != nil {
				return err
			}
			fmt.Printf("Cleaned %s\n", certname)
			return nil
		},
	}
	cmd.Flags().StringVar(&certname, "certname", "", "Subject name to clean")
	_ = cmd.MarkFlagRequired("certname")
	return cmd
}

func newGenerateCmd() *cobra.Command {
	var certname, outDir string
	var dnsNames []string
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a server-side key+cert pair",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient()
			if err != nil {
				return err
			}

			path, err := certnamePath("/puppet-ca/v1/generate/", certname)
			if err != nil {
				return err
			}
			// url.Values rather than substituting "&dns=" for every comma in
			// the raw flag value. That substitution could not tell a separator
			// between names from one inside a name, so a single --dns carrying
			// an "&" split into two SANs; Encode() percent-escapes each name
			// instead, and one flag stays one name. Only "dns" goes in here, so
			// Encode()'s key sort cannot reorder the list -- it preserves the
			// order of values within a key, which is the order the operator
			// typed and the order the server adds them to the SAN set.
			if len(dnsNames) > 0 {
				q := url.Values{}
				for _, name := range dnsNames {
					q.Add("dns", name)
				}
				path += "?" + q.Encode()
			}

			// certnamePath has validated certname by now, so the key path
			// cannot leave --out-dir.
			keyPath := filepath.Join(outDir, certname+"_key.pem")
			if err := checkKeyPath(outDir, keyPath); err != nil {
				return err
			}

			code, body, err := c.post(path, nil)
			if err != nil {
				return err
			}
			if err := checkHTTP(code, body, "POST", path); err != nil {
				return err
			}

			var result struct {
				PrivateKey  string `json:"private_key"`
				Certificate string `json:"certificate"`
			}
			if err := json.Unmarshal(body, &result); err != nil {
				return fmt.Errorf("could not parse response: %w", err)
			}

			if err := writeKeyFile(keyPath, result.PrivateKey); err != nil {
				return fmt.Errorf("failed to save private key to %s: %w (the certificate was issued; "+
					"run clean --certname before generating it again)", keyPath, err)
			}
			fmt.Fprintf(os.Stderr, "Private key saved to %s\n", keyPath)
			// NOT quoted, deliberately, and not an oversight: this is the PEM
			// itself on stdout, while the human-readable line above goes to
			// stderr. That split is a contract -- `openvox-ca-ctl generate ...
			// > cert.pem` has to yield a usable file -- so %q here would
			// corrupt every consumer that redirects. The escaping convention
			// in AGENTS.md covers operator-facing *messages*; this is data.
			fmt.Print(result.Certificate)
			return nil
		},
	}
	cmd.Flags().StringVar(&certname, "certname", "", "Subject name to generate")
	cmd.Flags().StringVar(&outDir, "out-dir", ".", "Directory to save the private key file")
	// StringSliceVar, matching "openvox-ca generate" exactly: same flag name,
	// same subcommand name, same arity. As a scalar this was last-wins, so
	// "--dns a.example.com --dns b.example.com" was accepted and issued a
	// certificate carrying only the second name -- an ambiguous request
	// answered with a wrong artefact rather than with a refusal. The help text
	// is the sibling's word for word, because the two being readable side by
	// side is the point.
	cmd.Flags().StringSliceVar(&dnsNames, "dns", nil, "DNS alt names (repeatable, or comma-separated)")
	_ = cmd.MarkFlagRequired("certname")
	return cmd
}

// checkKeyPath refuses, before generate or renew asks the server for anything,
// the key paths it would otherwise discover only once a certificate had been
// issued: a --out-dir that is not a directory, anything at the key path other
// than a regular file, and a key path it cannot even look at.
func checkKeyPath(outDir, keyPath string) error {
	fi, err := os.Stat(outDir)
	if err != nil {
		return fmt.Errorf("--out-dir: %w; nothing was sent to the server", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("--out-dir %s is not a directory; nothing was sent to the server", outDir)
	}
	fi, err = os.Lstat(keyPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("checking private key path: %w; nothing was sent to the server", err)
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("private key path %s is a symbolic link, and this command does not write through one; "+
			"nothing was sent to the server. Remove the link or choose another --out-dir", keyPath)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("private key path %s exists and is not a regular file; "+
			"nothing was sent to the server. Remove it or choose another --out-dir", keyPath)
	}
	return nil
}

// writeKeyFile writes the private key generate or renew obtained to path, at
// mode 0600.
//
// An existing regular file is overwritten, deliberately: the documented
// serving-certificate procedure points --out-dir at <cadir>/private, where the
// server has just written its own copy of the same key, and a reissue finds the
// copy the previous one left there.
//
// It writes in place rather than through storage.AtomicWriteFile, for two
// reasons. A rename would give that file a new owner, and the server reads it
// back as its tls_key, so a CLI run as root would lock a non-root server out
// of its own key. And a rename replaces a symlink planted at path, where this
// refuses one: O_NOFOLLOW closes the gap between checkKeyPath and the open,
// and O_NONBLOCK turns a FIFO with no reader into an error rather than a hang.
// A symlinked --out-dir is still followed, since that directory is the
// operator's own choice.
//
// The mode is narrowed before the old contents are discarded: fchmod needs
// ownership where the open needs only write access, so truncating first could
// empty a file this then fails to secure.
func writeKeyFile(path, keyPEM string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,
		storage.FilePermPrivate)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = f.Close()
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !fi.Mode().IsRegular() {
		return fail(fmt.Errorf("%s is not a regular file", path))
	}
	if err := f.Chmod(storage.FilePermPrivate); err != nil {
		return fail(err)
	}
	if err := f.Truncate(0); err != nil {
		return fail(err)
	}
	if _, err := f.WriteString(keyPEM); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	return f.Close()
}

// newImportCertCmd registers openvox-ca-ctl's "import-cert" subcommand,
// which imports a certificate issued OUTSIDE this CA's normal signing flow
// (e.g. migrated from a legacy CA sharing this CA's key) into the running
// server's inventory via PUT /certificate/{subject}. This is distinct from
// the "import" subcommand below, which imports a whole CA cert/key/CRL
// bundle offline, directly into storage.
func newImportCertCmd() *cobra.Command {
	var certname, certFile string
	cmd := &cobra.Command{
		Use:   "import-cert",
		Short: "Import an externally-issued certificate into the inventory",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			certPEM, err := os.ReadFile(certFile)
			if err != nil {
				return fmt.Errorf("reading --cert-file: %w", err)
			}

			c, err := newClient()
			if err != nil {
				return err
			}

			path, err := certnamePath("/puppet-ca/v1/certificate/", certname)
			if err != nil {
				return err
			}
			code, body, err := c.put(path, certPEM)
			if err != nil {
				return err
			}
			if err := checkHTTP(code, body, "PUT", path); err != nil {
				return err
			}

			var result struct {
				Subject   string `json:"subject"`
				Serial    string `json:"serial"`
				NotBefore string `json:"not_before"`
				NotAfter  string `json:"not_after"`
				Imported  bool   `json:"imported"`
			}
			if err := json.Unmarshal(body, &result); err != nil {
				return fmt.Errorf("could not parse response: %w", err)
			}
			// %q on every field, not just the subject: all four come out of
			// the same json.Unmarshal of the same response body, and this CLI
			// does not trust that body. The server serving this route does
			// validate -- PUT /certificate/{subject} reaches handlePutCert,
			// which gates on ca.ValidateSubject, and ImportCertificate
			// validates again -- but that is the honest server's behaviour,
			// not a property of the bytes arriving here. A compromised or
			// MITM'd server (see the --insecure warning) chooses all of them
			// freely, and a serial or a timestamp carries a terminator just as
			// well as a name does.
			if result.Imported {
				fmt.Printf("Imported %q (serial %q, valid %q to %q)\n",
					result.Subject, result.Serial, result.NotBefore, result.NotAfter)
			} else {
				fmt.Printf("%q already tracked (serial %q), no changes made\n",
					result.Subject, result.Serial)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&certname, "certname", "", "Subject name for the imported certificate")
	cmd.Flags().StringVar(&certFile, "cert-file", "", "Path to the certificate PEM to import")
	_ = cmd.MarkFlagRequired("certname")
	_ = cmd.MarkFlagRequired("cert-file")
	return cmd
}

func newSetupCmd() *cobra.Command {
	var caDir, hostname string
	var encryptKey bool
	var passphraseFile string
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Create a new CA certificate and key (offline)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			absDir, err := filepath.Abs(caDir)
			if err != nil {
				return fmt.Errorf("invalid --cadir: %w", err)
			}

			store := storage.New(absDir)

			// A cadir with a server already running against it is not one to
			// initialise. The filesystem backend has no distributed locking, so
			// exactly one process may be running against it, and this refuses
			// with the holder's name rather than racing the server's bootstrap.
			instanceLock, err := store.AcquireInstanceLock(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = instanceLock.Unlock() }()

			// Init either bootstraps a new CA or loads one that is already
			// there, and reports which only to the log. Ask the store first, so
			// the success line below can say which of the two happened.
			//
			// The check is not racy here even though it is two operations:
			// setup addresses a local directory through the filesystem backend,
			// which has no distributed locking and so admits exactly one
			// instance, and the instance lock taken above is held across both.
			// Nothing can put a CA in the cadir in the gap. Given that, a
			// successful Init with a certificate already present loaded it --
			// Init's fast path -- and a successful Init with none bootstrapped
			// one, because every other combination (cert without key, key
			// without cert) is refused rather than returning nil.
			existingCA, err := store.HasCACert(cmd.Context())
			if err != nil {
				return fmt.Errorf("checking for an existing CA certificate in %s: %w", absDir, err)
			}

			myCA := ca.New(store, ca.AutosignConfig{Mode: "off"}, hostname)
			myCA.EncryptCAKey = encryptKey
			myCA.KeyPassphrase = ca.KeyPassphraseConfig{
				PassphraseFile: passphraseFile,
			}
			if err := myCA.Init(cmd.Context()); err != nil {
				return err
			}

			// The subject in force, read back off the certificate, rather than
			// one assembled from --hostname. On the load path --hostname has no
			// effect at all -- the CN is fixed when a CA is bootstrapped, once
			// and permanently -- so echoing it named a CA that existed nowhere,
			// and did so on stdout while the truthful log line went to stderr.
			//
			// %q because on that path this value comes off a certificate found
			// in the cadir rather than from anything this process chose, which
			// is exactly the case AGENTS.md's escaping rule covers: a control
			// character in a subject would otherwise write its own line of
			// operator-facing output.
			subject := myCA.CACert.Subject.CommonName
			if existingCA {
				fmt.Printf("Existing CA certificate found in %s (CN: %q)\n", absDir, subject)
			} else {
				fmt.Printf("CA certificate and key created in %s (CN: %q)\n", absDir, subject)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&caDir, "cadir", "", "Directory to create the CA certificate and key in")
	cmd.Flags().StringVar(&hostname, "hostname", "puppet", "Hostname for the CA certificate CN")
	cmd.Flags().BoolVar(&encryptKey, "encrypt-ca-key", false, "Encrypt the CA private key at rest")
	cmd.Flags().StringVar(&passphraseFile, "ca-key-passphrase-file", "", "Path to file containing the CA key passphrase")
	_ = cmd.MarkFlagRequired("cadir")
	return cmd
}

func newImportCmd() *cobra.Command {
	var caDir, certBundle, privateKey, crlChain, passphraseFile string
	var encryptKey, allowPlaintext bool
	var crlValidityDays int
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import an external CA cert/key (offline)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			absDir, err := filepath.Abs(caDir)
			if err != nil {
				return fmt.Errorf("invalid --cadir: %w", err)
			}
			// The upper bound is the most days a time.Duration can hold; past
			// it the conversion below wraps, to a negative window the import
			// would silently replace with the default or to a short one.
			if maxDays := int(math.MaxInt64 / int64(24*time.Hour)); crlValidityDays <= 0 || crlValidityDays > maxDays {
				return fmt.Errorf("--crl-validity-days must be a positive number of days no greater than %d, not %d",
					maxDays, crlValidityDays)
			}

			certPEM, err := os.ReadFile(certBundle)
			if err != nil {
				return fmt.Errorf("reading --cert-bundle: %w", err)
			}
			if privateKey == "" {
				// The CA key may legitimately not exist as a file: with
				// ca_key_provider set it lives in OpenBao Transit or a PKCS#11
				// token and is never exportable. That case is served by
				// "openvox-ca import-ca-cert", which reaches the configured
				// provider and proves the certificate matches the key instead of
				// being handed it. This command cannot: it addresses a local
				// directory only.
				return fmt.Errorf("--private-key is required by this command.\n\n" +
					"If the CA key lives at a provider (ca_key_provider: openbao) there is no key file to " +
					"supply — use 'openvox-ca import-ca-cert --cert-bundle <file>' instead, which reads the " +
					"server configuration and reaches the key where it actually lives")
			}
			keyPEM, err := os.ReadFile(privateKey)
			if err != nil {
				return fmt.Errorf("reading --private-key: %w", err)
			}
			var crlPEM []byte
			if crlChain != "" {
				crlPEM, err = os.ReadFile(crlChain)
				if err != nil {
					return fmt.Errorf("reading --crl-chain: %w", err)
				}
			}

			store := storage.New(absDir)

			// Replacing the CA certificate and key under a running server is the
			// unsupported configuration this refuses: one instance is all the
			// filesystem backend supports.
			instanceLock, err := store.AcquireInstanceLock(cmd.Context())
			if err != nil {
				return err
			}
			defer func() { _ = instanceLock.Unlock() }()

			opts := ca.ImportCAOptions{
				EncryptCAKey:                encryptKey,
				KeyPassphrase:               ca.KeyPassphraseConfig{PassphraseFile: passphraseFile},
				AllowPlaintextOverEncrypted: allowPlaintext,
				CRLValidity:                 time.Duration(crlValidityDays) * 24 * time.Hour,
			}
			if err := ca.ImportCAWithOptions(cmd.Context(), store, certPEM, keyPEM, crlPEM, opts); err != nil {
				return err
			}
			fmt.Printf("CA certificate and key imported into %s\n", absDir)
			// The import has parsed and validated this bundle already, so a
			// parse failure here cannot happen; if it did, the import still
			// stands and there is simply no advice to give.
			if certs, err := ca.ParseCABundle(certPEM); err == nil && len(certs) > 0 {
				if advice, _ := ca.CAKeyAdvice(certs[0].PublicKey); advice != "" {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %s\n", advice)
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&caDir, "cadir", "", "CA storage directory")
	cmd.Flags().StringVar(&certBundle, "cert-bundle", "", "Path to CA certificate PEM")
	cmd.Flags().StringVar(&privateKey, "private-key", "", "Path to CA private key PEM (required; see 'openvox-ca import-ca-cert' when the key lives at a provider)")
	cmd.Flags().StringVar(&crlChain, "crl-chain", "", "Path to a CRL PEM, or several concatenated in any order (optional; when omitted the stored CRL chain is left as it is, one is generated if none is stored, and the import is refused if nothing stored was signed by the certificate being imported)")
	cmd.Flags().BoolVar(&encryptKey, "encrypt-ca-key", false, "Encrypt the CA private key at rest (an encrypted --private-key is always stored encrypted)")
	cmd.Flags().StringVar(&passphraseFile, "ca-key-passphrase-file", "", "Path to file containing the CA key passphrase (default: the "+ca.DefaultPassphraseEnvVar+" environment variable)")
	cmd.Flags().BoolVar(&allowPlaintext, "allow-plaintext-ca-key", false, "Allow a plaintext --private-key to replace an encrypted CA key in storage")
	cmd.Flags().IntVar(&crlValidityDays, "crl-validity-days", int(ca.CRLValidity/(24*time.Hour)),
		"Days the CRL import signs stays valid, when it has to sign one (neither --crl-chain nor the store holds a CRL signed by the imported CA certificate); pass the server's crl_validity_days")
	cmd.MarkFlagsMutuallyExclusive("encrypt-ca-key", "allow-plaintext-ca-key")
	_ = cmd.MarkFlagRequired("cadir")
	_ = cmd.MarkFlagRequired("cert-bundle")
	return cmd
}

// ---------- main ----------

func main() {
	os.Exit(exitStatus(newRootCmd().Execute()))
}

// newRootCmd builds and returns the fully-configured root command, including
// all flag wiring. Extracted from main() so the command can be exercised in
// unit tests (e.g. flag behaviour) without invoking os.Exit.
func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:     "openvox-ca-ctl",
		Short:   "Operator management CLI for openvox-ca",
		Version: version.Full(),
		Long: `openvox-ca-ctl manages certificates on a running openvox-ca server.

Global flags may be placed before or after the subcommand name.`,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			resolved := resolveConfigFile(globalConfigFile, "OPENVOX_CA_CTL_CONFIG", defaultCtlConfigFile)
			cfg, err := loadCtlConfig(resolved)
			if err != nil {
				// A configuration fault, not a command-line one: see
				// silenceUsageOnceRunning.
				cmd.SilenceUsage = true
				return err
			}

			// Apply explicitly-set CLI flags (highest precedence).
			pf := cmd.Root().PersistentFlags()
			if pf.Changed("server-url") {
				cfg.ServerURL = globalServerURL
			}
			if pf.Changed("ca-cert") {
				cfg.CACert = globalCACert
			}
			if pf.Changed("client-cert") {
				cfg.ClientCert = globalClientCert
			}
			if pf.Changed("client-key") {
				cfg.ClientKey = globalClientKey
			}
			if pf.Changed("verbose") {
				cfg.Verbose = globalVerbose
			}
			if pf.Changed("insecure") {
				cfg.Insecure = globalInsecure
			}

			// Assign resolved values back to globals used by subcommands.
			globalServerURL = cfg.ServerURL
			globalCACert = cfg.CACert
			globalClientCert = cfg.ClientCert
			globalClientKey = cfg.ClientKey
			globalVerbose = cfg.Verbose
			globalInsecure = cfg.Insecure

			if globalVerbose {
				slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
			}
			return nil
		},
	}

	pf := rootCmd.PersistentFlags()
	pf.StringVar(&globalConfigFile, "config", "", "Path to YAML config file (default: "+defaultCtlConfigFile+" if it exists)")
	pf.StringVar(&globalServerURL, "server-url", "https://localhost:8140", "openvox-ca server URL")
	pf.StringVar(&globalCACert, "ca-cert", "", "Path to CA cert PEM for TLS verification (omit to use system trust store)")
	pf.StringVar(&globalClientCert, "client-cert", "", "Path to client certificate PEM for mTLS")
	pf.StringVar(&globalClientKey, "client-key", "", "Path to client private key PEM for mTLS")
	// The -v shorthand keeps this in line with the server binary, where -v is
	// --verbosity; it also stops cobra claiming -v as a shorthand for the
	// synthesised --version flag, which would give the two sibling binaries
	// opposite meanings for -v.
	pf.BoolVarP(&globalVerbose, "verbose", "v", false, "Enable verbose logging")
	pf.BoolVar(&globalInsecure, "insecure", false, "Skip TLS server certificate verification (vulnerable to MITM; use only for testing)")

	rootCmd.AddCommand(
		newListCmd(),
		newSignCmd(),
		newRevokeCmd(),
		newReissueCRLCmd(),
		newCleanCmd(),
		newGenerateCmd(),
		newRenewCmd(),
		newImportCertCmd(),
		newSetupCmd(),
		newImportCmd(),
		newMigrateCmd(),
	)
	silenceUsageOnceRunning(rootCmd)
	cliusage.MarkRequired(rootCmd)

	return rootCmd
}

// silenceUsageOnceRunning makes every command under root print its usage only
// for the errors cobra raises before the command runs: an unknown flag, a
// stray argument, a required flag missing. Those are mistakes on the command
// line, and the usage shows what the command takes, as puppetserver ca prints
// it. Once a command is running, a failure is about the server or the store,
// and a screenful of usage would bury it.
//
// SilenceUsage cannot be set up front for that, because cobra checks required
// flags after PersistentPreRunE, so it is set as each RunE starts instead.
// The root's PersistentPreRunE sets it for itself when loading the
// configuration fails.
func silenceUsageOnceRunning(cmd *cobra.Command) {
	for _, sub := range cmd.Commands() {
		silenceUsageOnceRunning(sub)
	}
	if run := cmd.RunE; run != nil {
		cmd.RunE = func(c *cobra.Command, args []string) error {
			c.SilenceUsage = true
			return run(c, args)
		}
	}
}

// noArgs refuses positional arguments, which no subcommand takes. cobra would
// otherwise accept and discard them, so a typo after a well-formed command
// went unreported; puppetserver ca refuses them too ("Unknown input").
//
// `sign node1.example.com` is what a `puppet cert sign` user types first, so a
// lone argument that would be a valid --certname, on a command that has that
// flag and was not given it, gets the flag suggested. Only a valid name is
// echoed into the suggestion, since anything else would not work if pasted.
func noArgs(cmd *cobra.Command, args []string) error {
	switch {
	case len(args) == 0:
		return nil
	case len(args) == 1:
		if f := cmd.Flags().Lookup("certname"); f != nil && !f.Changed && ca.ValidateSubject(args[0]) == nil {
			return fmt.Errorf("unexpected argument %q; did you mean --certname %s?", args[0], args[0])
		}
		return fmt.Errorf("unexpected argument %q", args[0])
	default:
		return fmt.Errorf("unexpected arguments %q", args)
	}
}
