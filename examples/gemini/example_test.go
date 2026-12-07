package gemini_test

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"

	"github.com/wgx/goaway"
)

func serveGemini(guard *goaway.Guard, writer io.Writer, ip netip.Addr, target *url.URL) {
	req := goaway.Request{IP: ip, Protocol: goaway.Gemini, Path: target.Path}
	status, retry, closeConnection := guard.Evaluate(req).GeminiResponse()
	switch {
	case closeConnection:
		return // The listener owns and closes the connection.
	case status == 44:
		fmt.Fprintf(writer, "44 %d\r\n", retry)
	case status == 59:
		fmt.Fprint(writer, "59 Bad request\r\n")
	default:
		// Serve the resource here and observe the status actually sent.
		fmt.Fprint(writer, "51 Not found\r\n")
		guard.ObserveGeminiStatus(req, 51)
	}
}

func Example() {
	guard, err := goaway.New(goaway.DefaultConfig())
	if err != nil {
		panic(err)
	}
	defer guard.Close()

	ip := netip.MustParseAddr("192.0.2.1")
	target, err := url.Parse("gemini://example.org/missing")
	if err != nil {
		panic(err)
	}

	// The listener can call CheckIP before TLS if it has a trusted client IP.
	var response bytes.Buffer
	serveGemini(guard, &response, ip, target)
	fmt.Println(strings.TrimSpace(response.String()))
	// Output: 51 Not found
}
