package goaway

import (
	"io"
	"net/http"
	"strconv"
)

// Middleware rejects blocked requests before invoking next. It observes the
// final response status for requests that reach next.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := Request{IP: g.resolveIP(r), Protocol: HTTP, Path: r.URL.Path}
		decision := g.Evaluate(req)
		if decision.Rejected() {
			status := http.StatusForbidden
			if decision.Reason == MissingScan {
				status = http.StatusTooManyRequests
				w.Header().Set("Retry-After", strconv.FormatInt(decision.RetryAfter(), 10))
			}
			w.WriteHeader(status)
			return
		}
		observer := responseObserver{ResponseWriter: w}
		next.ServeHTTP(observeWriter(&observer), r)
		if observer.status == http.StatusNotFound {
			g.ObserveMissing(req)
		}
	})
}

type responseObserver struct {
	http.ResponseWriter
	status int
}

func (w *responseObserver) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseObserver) WriteHeader(status int) {
	w.ResponseWriter.WriteHeader(status)
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
}

func (w *responseObserver) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}

func (w *responseObserver) ReadFrom(reader io.Reader) (int64, error) {
	if readerFrom, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := readerFrom.ReadFrom(reader)
		if n > 0 && w.status == 0 {
			w.status = http.StatusOK
		}
		return n, err
	}
	return io.Copy(struct{ io.Writer }{w}, reader)
}

func (w *responseObserver) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil && w.status == 0 {
		w.status = http.StatusOK
	}
	return err
}

type wrappedFlusher struct{ observer *responseObserver }

func (f wrappedFlusher) Flush() { _ = f.observer.FlushError() }

// Keep the original writer's optional interfaces visible to callers that
// check them with type assertions. Unwrap also supports ResponseController.
func observeWriter(observer *responseObserver) http.ResponseWriter {
	writer := observer.ResponseWriter
	capabilities := 0
	if _, ok := writer.(http.Flusher); ok {
		capabilities |= 1
	}
	if _, ok := writer.(http.Hijacker); ok {
		capabilities |= 2
	}
	if _, ok := writer.(http.Pusher); ok {
		capabilities |= 4
	}
	if _, ok := writer.(http.CloseNotifier); ok {
		capabilities |= 8
	}
	switch capabilities {
	case 1:
		return struct {
			*responseObserver
			http.Flusher
		}{observer, http.Flusher(wrappedFlusher{observer})}
	case 2:
		return struct {
			*responseObserver
			http.Hijacker
		}{observer, writer.(http.Hijacker)}
	case 3:
		return struct {
			*responseObserver
			http.Flusher
			http.Hijacker
		}{observer, http.Flusher(wrappedFlusher{observer}), writer.(http.Hijacker)}
	case 4:
		return struct {
			*responseObserver
			http.Pusher
		}{observer, writer.(http.Pusher)}
	case 5:
		return struct {
			*responseObserver
			http.Flusher
			http.Pusher
		}{observer, http.Flusher(wrappedFlusher{observer}), writer.(http.Pusher)}
	case 6:
		return struct {
			*responseObserver
			http.Hijacker
			http.Pusher
		}{observer, writer.(http.Hijacker), writer.(http.Pusher)}
	case 7:
		return struct {
			*responseObserver
			http.Flusher
			http.Hijacker
			http.Pusher
		}{observer, http.Flusher(wrappedFlusher{observer}), writer.(http.Hijacker), writer.(http.Pusher)}
	case 8:
		return struct {
			*responseObserver
			http.CloseNotifier
		}{observer, writer.(http.CloseNotifier)}
	case 9:
		return struct {
			*responseObserver
			http.Flusher
			http.CloseNotifier
		}{observer, http.Flusher(wrappedFlusher{observer}), writer.(http.CloseNotifier)}
	case 10:
		return struct {
			*responseObserver
			http.Hijacker
			http.CloseNotifier
		}{observer, writer.(http.Hijacker), writer.(http.CloseNotifier)}
	case 11:
		return struct {
			*responseObserver
			http.Flusher
			http.Hijacker
			http.CloseNotifier
		}{observer, http.Flusher(wrappedFlusher{observer}), writer.(http.Hijacker), writer.(http.CloseNotifier)}
	case 12:
		return struct {
			*responseObserver
			http.Pusher
			http.CloseNotifier
		}{observer, writer.(http.Pusher), writer.(http.CloseNotifier)}
	case 13:
		return struct {
			*responseObserver
			http.Flusher
			http.Pusher
			http.CloseNotifier
		}{observer, http.Flusher(wrappedFlusher{observer}), writer.(http.Pusher), writer.(http.CloseNotifier)}
	case 14:
		return struct {
			*responseObserver
			http.Hijacker
			http.Pusher
			http.CloseNotifier
		}{observer, writer.(http.Hijacker), writer.(http.Pusher), writer.(http.CloseNotifier)}
	case 15:
		return struct {
			*responseObserver
			http.Flusher
			http.Hijacker
			http.Pusher
			http.CloseNotifier
		}{observer, http.Flusher(wrappedFlusher{observer}), writer.(http.Hijacker), writer.(http.Pusher), writer.(http.CloseNotifier)}
	default:
		return observer
	}
}
