//go:build ebpf

package ebpf

// objects_ebpf_test.go - validates the checked-in BPF object against the Go
// loader without a kernel.
//
// The loader is Linux-only, but the object contract is not: this test parses
// the embedded ELF with cilium/ebpf's spec loader and reflects over the
// `ebpf:` struct tags, so a renamed C section or map is caught on any
// development machine (`go test -tags ebpf ./internal/xray/ebpf/`).

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
)

func TestEmbeddedObjectMatchesLoader(t *testing.T) {
	if len(embeddedObject) == 0 {
		t.Fatal("the embedded BPF object is empty")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(embeddedObject))
	if err != nil {
		t.Fatalf("the checked-in object is not a loadable ELF: %v", err)
	}
	checkSpecAgainstStruct(t, spec, reflect.TypeOf(objects{}))
	// The program count the loader attaches must exist in the object.
	if len(spec.Programs) < 10 {
		t.Errorf("object has %d programs, want at least 10", len(spec.Programs))
	}
}

func TestEmbeddedXDPObjectMatchesLoader(t *testing.T) {
	if len(embeddedXDPObject) == 0 {
		t.Fatal("the embedded XDP object is empty")
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(embeddedXDPObject))
	if err != nil {
		t.Fatalf("the checked-in XDP object is not a loadable ELF: %v", err)
	}
	checkSpecAgainstStruct(t, spec, reflect.TypeOf(xdpObjects{}))
	if spec.Programs["xdp_shield"] == nil || spec.Programs["xdp_shield"].Type.String() != "XDP" {
		t.Fatalf("xdp_shield is not an XDP program: %+v", spec.Programs)
	}
	if spec.Maps["blocked_ips"] == nil || spec.Maps["blocked_ips"].Type.String() != "LRUHash" {
		t.Fatalf("blocked_ips is not an LRU hash: %+v", spec.Maps)
	}
	if spec.Maps["rate_limit"] == nil || spec.Maps["config"] == nil || spec.Maps["stats"] == nil {
		t.Fatalf("missing maps: %+v", spec.Maps)
	}
}

// checkSpecAgainstStruct proves every `ebpf:` tag names something in the ELF.
func checkSpecAgainstStruct(t *testing.T, spec *ebpf.CollectionSpec, typ reflect.Type) {
	t.Helper()
	checked := 0
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Tag.Get("ebpf")
		if name == "" {
			continue
		}
		checked++
		if spec.Maps[name] == nil && spec.Programs[name] == nil {
			t.Errorf("the loader expects %q but the object has no such map or program", name)
		}
	}
	if checked == 0 {
		t.Fatalf("%s has no ebpf tags to check", typ)
	}
}
