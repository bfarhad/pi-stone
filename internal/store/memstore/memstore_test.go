package memstore

import (
	"testing"

	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return New() })
}
