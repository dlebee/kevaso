package agent

import (
	"testing"

	"kevaso.com/core/api/client"
)

// A system node's worker hands the agent a client with no identity of its own for its silos'
// requests (its own client's in-process connection is the host): the endpoint uses that one.
func TestEndpointUsesTheSiloAPIClientWhenGiven(t *testing.T) {
	own := client.New("http://kevasod")
	silo := client.New("http://kevasod")
	if got := (&Agent{Client: own, SiloAPI: silo}).siloAPI(); got != silo {
		t.Errorf("with SiloAPI: the endpoint passes silos' requests through %p, want SiloAPI %p", got, silo)
	}
	if got := (&Agent{Client: own}).siloAPI(); got == nil || got == own {
		t.Errorf("without SiloAPI: %p, want Client without its certificate (a new client)", got)
	}
}
