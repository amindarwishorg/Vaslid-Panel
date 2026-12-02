// xffproxy: a minimal reverse proxy for the XFF tests (like a CDN in front of
// an xray WebSocket inbound): forwards every request (WebSocket included) to
// -to and sets X-Forwarded-For to -client; adds -secret as a header name when
// given (the panel's trusted-proxy header). Test tool only.
package main

import (
	"flag"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18081", "listen address")
	to := flag.String("to", "", "upstream base URL, e.g. http://n2.example.com:8080")
	client := flag.String("client", "198.51.100.50", "client address to put into X-Forwarded-For")
	secret := flag.String("secret", "", "trusted-proxy header name to add (empty: none)")
	flag.Parse()
	u, err := url.Parse(*to)
	if err != nil || u.Host == "" {
		log.Fatal("bad -to")
	}
	p := httputil.NewSingleHostReverseProxy(u)
	d := p.Director
	p.Director = func(r *http.Request) {
		d(r)
		r.Host = u.Host
		r.Header.Set("X-Forwarded-For", *client) // the proxy appends the real peer after it
		if *secret != "" {
			r.Header.Set(*secret, "1")
		}
	}
	log.Fatal(http.ListenAndServe(*listen, p))
}
