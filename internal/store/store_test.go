package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func sample(t *testing.T) *State {
	t.Helper()
	s, err := New(netip.MustParsePrefix("10.8.0.1/24"), 51820, 1420)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		priv, _ := wgtypes.GeneratePrivateKey()
		psk, _ := wgtypes.GenerateKey()
		s.Peers = append(s.Peers, Peer{
			ID: fmt.Sprint(i), Name: fmt.Sprintf("peer %d", i),
			PublicKey: PublicKey{priv.PublicKey()}, PresharedKey: NewSecret(psk),
			Address:   netip.AddrFrom4([4]byte{10, 8, 0, byte(i + 2)}),
			Subnets:   []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(i), 0}), 24)},
			CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		})
	}
	return s
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if _, err := Load(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want ErrNotExist, got %v", err)
	}
	want := sample(t)
	for range 2 { // the second time over an existing file
		if err := Save(path, want); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("the state changed after a round trip")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
	if files, _ := os.ReadDir(filepath.Dir(path)); len(files) != 1 {
		t.Errorf("temporary files left behind: %v", files)
	}
}

func TestSaveInvalidKeepsOldFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := sample(t)
	if err := Save(path, s); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	s.Peers[1].Address = s.Peers[0].Address
	if err := Save(path, s); err == nil {
		t.Fatal("an invalid state was written")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the old file changed")
	}
}

func TestLoadRejects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	for name, data := range map[string]string{
		"truncated":     `{"version": 1, "ser`,
		"empty":         ``,
		"newer version": `{"version": 99}`,
		"no server":     `{"version": 1}`,
		"malformed key": `{"version": 1, "server": {"private_key": "SECRETVALUE"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			os.WriteFile(path, []byte(data), 0o600)
			_, err := Load(path)
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), "SECRETVALUE") {
				t.Fatalf("the key leaked into the error: %v", err)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	for name, spoil := range map[string]func(*State){
		"port":                          func(s *State) { s.Server.ListenPort = 0 },
		"server on the network address": func(s *State) { s.Server.Address = netip.MustParsePrefix("10.8.0.0/24") },
		"duplicate id":                  func(s *State) { s.Peers[1].ID = s.Peers[0].ID },
		"duplicate key":                 func(s *State) { s.Peers[1].PublicKey = s.Peers[0].PublicKey },
		"peer with the server key":      func(s *State) { s.Peers[0].PublicKey.Key = s.Server.PrivateKey.Reveal().PublicKey() },
		"no psk":                        func(s *State) { s.Peers[0].PresharedKey = Secret{} },
		"peer with the server address":  func(s *State) { s.Peers[0].Address = s.Server.Address.Addr() },
		"address outside the subnet":    func(s *State) { s.Peers[0].Address = netip.MustParseAddr("10.9.0.2") },
		"no address":                    func(s *State) { s.Peers[0].Address = netip.Addr{} },
		"overlapping subnets":           func(s *State) { s.Peers[1].Subnets = s.Peers[0].Subnets },
		"name with a newline":           func(s *State) { s.Peers[0].Name = "a\nPostUp = x" },
		"blank name":                    func(s *State) { s.Peers[0].Name = "  " },
		"endpoint with a port":          func(s *State) { s.Server.Endpoint = "vpn.example.com:51820" },
		"endpoint injection":            func(s *State) { s.Server.Endpoint = "a\nPostUp = x" },
		"endpoint with bad characters":  func(s *State) { s.Server.Endpoint = "a_b/c.com" },
	} {
		t.Run(name, func(t *testing.T) {
			s := sample(t)
			s.Server.Endpoint = "vpn.example.com"
			if err := s.Validate(); err != nil {
				t.Fatalf("the initial state is invalid: %v", err)
			}
			spoil(s)
			if s.Validate() == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestSecretIsNotPrinted(t *testing.T) {
	s := sample(t)
	var out bytes.Buffer
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
		fmt.Fprintf(&out, verb+"\n", s.Server.PrivateKey)
		fmt.Fprintf(&out, verb+"\n", s.Server)
	}
	slog.New(slog.NewTextHandler(&out, nil)).Info("test", "key", s.Server.PrivateKey, "server", s.Server)

	key := s.Server.PrivateKey.Reveal()
	for _, leak := range []string{
		key.String(), fmt.Sprintf("%x", key[:]), strings.Trim(fmt.Sprintf("%d", key[:]), "[]"),
	} {
		if strings.Contains(out.String(), leak) {
			t.Fatalf("the key leaked into the output:\n%s", &out)
		}
	}
}

func TestValidateForwards(t *testing.T) {
	good := Forward{ID: "a", Name: "web", Proto: TCP, Port: 80, Enabled: true}
	for name, tt := range map[string]struct {
		edit func(*Forward)
		ok   bool
	}{
		"device":                {func(*Forward) {}, true},
		"network behind a peer": {func(f *Forward) { f.Target = netip.MustParseAddr("192.168.1.9") }, true},
		"other address":         {func(f *Forward) { f.Target = netip.MustParseAddr("1.1.1.1") }, false},
		"the server":            {func(f *Forward) { f.Target = netip.MustParseAddr("10.8.0.1") }, false},
		"no address":            {func(f *Forward) { f.Target = netip.Addr{} }, false},
		"no port":               {func(f *Forward) { f.Port = 0 }, false},
		"range":                 {func(f *Forward) { f.PortEnd = 90 }, true},
		"reversed range":        {func(f *Forward) { f.PortEnd = 79 }, false},
		"range with a new port": {func(f *Forward) { f.PortEnd, f.TargetPort = 90, 8080 }, false},
		"protocol":              {func(f *Forward) { f.Proto = "icmp" }, false},
		"WireGuard port, tcp":   {func(f *Forward) { f.Port = 51820 }, true},
		"WireGuard port, udp":   {func(f *Forward) { f.Proto, f.Port, f.PortEnd = Both, 51000, 52000 }, false},
		"taken port":            {func(f *Forward) { f.Port = 443 }, false},
		"inside a taken range":  {func(f *Forward) { f.Port, f.PortEnd, f.Proto = 400, 500, Both }, false},
		"same port, udp":        {func(f *Forward) { f.Port, f.Proto = 443, UDP }, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := sample(t)
			s.Peers[0].Subnets = []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
			s.Peers[1].Subnets = nil
			f := good
			f.Target = s.Peers[1].Address
			tt.edit(&f)
			s.Forwards = []Forward{{ID: "b", Name: "taken", Proto: TCP, Port: 443, Target: s.Peers[0].Address}, f}
			if err := s.Validate(); (err == nil) != tt.ok {
				t.Fatalf("error = %v, want ok = %v", err, tt.ok)
			}
		})
	}
}
