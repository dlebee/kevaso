package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"kevaso.com/core/api/meta"
	v1 "kevaso.com/core/api/v1"
)

// The reply to a write is decoded into new memory, not into the slices the caller's object
// already holds: a controller puts its informer's cached slices, or ones it handed a driver, in
// the status it writes, and decoding in place wrote into them under every other reader. What the
// reply leaves out (here its kind) keeps its value, as before.
func TestReplyDecodesIntoNewMemory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"metadata":{"name":"db","namespace":"payments","resourceVersion":"8"},` +
			`"status":{"published":[{"provider":"fake-dns","name":"db.example.com","type":"A","values":["198.51.100.99"]}]}}`))
	}))
	defer srv.Close()
	c := New(srv.URL)

	shared := []string{"198.51.100.10"}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() { // another reader of the shared values, as the informer's other users are
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = shared[0]
			}
		}
	}()
	obj := &v1.DNSRecord{TypeMeta: meta.TypeMeta{APIVersion: v1.APIVersion, Kind: "DNSRecord"},
		ObjectMeta: meta.ObjectMeta{Name: "db", Namespace: "payments", ResourceVersion: "7"}}
	obj.Status.Published = []v1.PublishedRecord{{Provider: "fake-dns", Name: "db.example.com", Type: "A", Values: shared}}
	err := c.UpdateStatus(context.Background(), obj)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if shared[0] != "198.51.100.10" {
		t.Errorf("the caller's slice was written: %v", shared)
	}
	if obj.ResourceVersion != "8" || len(obj.Status.Published) != 1 || obj.Status.Published[0].Values[0] != "198.51.100.99" || obj.Kind != "DNSRecord" {
		t.Errorf("obj doesn't hold the reply: %+v", obj)
	}
}
