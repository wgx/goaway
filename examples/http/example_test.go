package http_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/wgx/goaway"
)

func Example() {
	guard, err := goaway.New(goaway.DefaultConfig())
	if err != nil {
		panic(err)
	}
	defer guard.Close()

	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "Hello")
	})
	handler := guard.Middleware(app)

	for _, target := range []string{"/", "/.git/config"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
		fmt.Println(recorder.Code)
	}
	// Output:
	// 200
	// 403
}
