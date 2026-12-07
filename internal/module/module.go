package module

import (
	"context"
	"net/http"

	"github.com/NotPeppa/ZeroPanel/internal/system"
)

// Module matches §8.2 of the design spec.
type Module interface {
	ID() string
	Name() string
	Available(p system.Platform) (ok bool, reason string)
	Register(mux *http.ServeMux)
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

type Descriptor struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}
