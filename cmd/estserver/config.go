/*
Copyright (c) 2020 GMO GlobalSign, Inc.

Licensed under the MIT License (the "License"); you may not use this file except
in compliance with the License. You may obtain a copy of the License at

https://opensource.org/licenses/MIT

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/globalsign/est/internal/cas"
	"github.com/globalsign/est/internal/mockca"
	"github.com/globalsign/est/internal/tacra"
)

// config contains the EST server configuration. The server runs with one of
// three backends, never two. Without a tacra or a credential_acquisition
// section it runs with the mock CA, the CA of the sample server of the
// original project, for testing and development: mock_ca names its
// certificates and key, the CA is transient without it, and attest adds the
// mock attest operations. With a tacra section it runs with the TACRA backend
// that forwards to deployed verifiers and RATS Relying Parties
// (internal/tacra; estserver.json.example). With a credential_acquisition
// section it runs with the backend that hosts the CAS Server Plug-in of TACRA
// (internal/cas). With either section the server does not create the mock CA.
// A configuration is decoded strictly: an unknown field is an error.
type config struct {
	MockCA              *mockCAConfig `json:"mock_ca,omitempty"`
	TLS                 *tlsConfig    `json:"tls,omitempty"`
	AllowedHosts        []string      `json:"allowed_hosts,omitempty"`
	Attest              *attestConfig `json:"attest,omitempty"`
	Tacra               *tacra.Config `json:"tacra,omitempty"` // the deployed verifiers and RATS Relying Parties, instead of the mock
	HealthCheckPassword string        `json:"healthcheck_password"`
	RateLimit           int           `json:"rate_limit"`
	Timeout             int           `json:"timeout"`
	Logfile             string        `json:"log_file"`
	WireLog             string        `json:"wire_log,omitempty"` // every attest-* exchange, as it crossed the wire
	// With CredentialAcquisition the server hosts the CAS Server Plug-in of TACRA: it appraises, has the Credential
	// Authority certify and seals the credentials of the Secret Vault itself, instead of the mock or of forwarding.
	CredentialAcquisition *cas.Config `json:"credential_acquisition,omitempty"`
}

// mockCA returns the mock CA that the server runs with: the one that mock_ca
// names, or a transient one. It returns nil for a configuration with a tacra
// or a credential_acquisition section: that server does not create the mock
// CA.
func (c *config) mockCA() (*mockca.MockCA, error) {
	switch {
	case c.Tacra != nil || c.CredentialAcquisition != nil:
		return nil, nil
	case c.MockCA != nil:
		return mockca.NewFromFiles(c.MockCA.Certs, c.MockCA.Key)
	default:
		return mockca.NewTransient()
	}
}

// attestConfig contains the attested credential acquisition configuration.
// The CAS decides the credential acquisition mechanism per target.
type attestConfig struct {
	Targets                  []mockca.TargetPolicy `json:"targets,omitempty"`
	TrustedProviderPublicKey string                `json:"trusted_provider_public_key"`
}

// mockCAConfig contains the mock CA configuration.
type mockCAConfig struct {
	Certs string `json:"certificates"`
	Key   string `json:"private_key"`
}

// tlsConfig contains the server's TLS configuration.
type tlsConfig struct {
	ListenAddr string   `json:"listen_address"`
	Certs      string   `json:"certificates"`
	Key        string   `json:"private_key"`
	ClientCAs  []string `json:"client_cas,omitempty"`
}

// configFromFile returns a new EST server configuration from a JSON-encoded
// configuration file.
func configFromFile(filename string) (*config, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	return parseConfig(data)
}

// parseConfig decodes a configuration strictly: an unknown field, or anything
// after the configuration object, is an error. With a tacra or a
// credential_acquisition section the TLS certificates of the server are
// required, and the sections of the mock CA are refused: the server runs one
// backend.
func parseConfig(data []byte) (*config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var cfg config
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the configuration object")
	}

	if cfg.CredentialAcquisition != nil {
		switch {
		case cfg.Tacra != nil || cfg.MockCA != nil || cfg.Attest != nil:
			return nil, errors.New("credential_acquisition does not mix with tacra or with the mock CA (mock_ca, attest): the server runs one of them")
		case cfg.TLS == nil:
			return nil, errors.New("no tls section: with credential_acquisition the certificates and the private key of the server are required")
		case cfg.TLS.ListenAddr == "" || cfg.TLS.Certs == "" || cfg.TLS.Key == "":
			return nil, errors.New("tls: listen_address, certificates and private_key are required")
		}
	}

	if cfg.Tacra != nil {
		switch {
		case cfg.MockCA != nil || cfg.Attest != nil:
			return nil, errors.New("tacra and the mock CA (mock_ca, attest) do not mix: the server runs one or the other")
		case cfg.TLS == nil:
			return nil, errors.New("no tls section: with the TACRA backend the server's certificates and private key are required")
		case cfg.TLS.ListenAddr == "" || cfg.TLS.Certs == "" || cfg.TLS.Key == "":
			return nil, errors.New("tls: listen_address, certificates and private_key are required")
		}
	}

	return &cfg, nil
}

const sample = `{
    "mock_ca": {
        "certificates": "/path/to/CA/certificates.pem",
        "private_key": "/path/to/CA/private/key.pem"
    },
    "tls": {
        "listen_address": "localhost:8443",
        "certificates": "/path/to/server/certificates.pem",
        "private_key": "/path/to/server/private/key.pem",
        "client_cas": [
            "/path/to/first/client/CA/root/certificate.pem",
            "/path/to/second/client/CA/root/certificate.pem",
            "/path/to/third/client/CA/root/certificate.pem"
        ]
    },
    "allowed_hosts": [
        "localhost",
        "127.0.0.1",
        "[::1]"
    ],
    "attest": {
        "trusted_provider_public_key": "/path/to/mock/provider-public-key.pem",
        "targets": [
            {
                "name": "RUP-workload-1",
                "mechanism": "enroll",
                "freshness_kind": "present-nonce"
            },
            {
                "name": "RUP-workload-2",
                "mechanism": "retrieve",
                "freshness_kind": "present-epoch",
                "epoch_marker": "deployment-epoch-1"
            }
        ]
    },
    "healthcheck_password": "xyzzy",
    "rate_limit": 150,
    "timeout": 30,
    "log_file": "/path/to/log.file",
    "wire_log": "/path/to/wire.log"
}`

// sampleConfig outputs a sample configuration file.
func sampleConfig() {
	fmt.Println(sample)
}
