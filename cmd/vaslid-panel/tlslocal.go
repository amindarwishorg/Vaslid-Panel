package main

import "crypto/tls"

// insecureLocal is used only for the post-install health probe against
// 127.0.0.1, where the certificate (issued for the domain or still the
// temporary self-signed one) can never match the loopback address.
func insecureLocal() *tls.Config { return &tls.Config{InsecureSkipVerify: true} } // #nosec G402 -- loopback health check only
