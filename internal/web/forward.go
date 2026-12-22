package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Den4enko/wgpanel/internal/panel"
	"github.com/Den4enko/wgpanel/internal/store"
)

// forwardForm keeps the values as strings, for the same reason as form does.
type forwardForm struct {
	Error string
	View  panel.View
	Rule  panel.ForwardView

	Name, Proto, Port  string
	Target, Address    string // Target is the address of a device, or "custom" for Address
	TargetPort, Action string // Action is where the form is sent
}

func readForwardForm(r *http.Request) forwardForm {
	get := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	return forwardForm{Name: get("name"), Proto: get("proto"), Port: get("port"),
		Target: get("target"), Address: get("address"), TargetPort: get("target_port"), Action: r.URL.Path}
}

func (f forwardForm) input() (in panel.ForwardInput, err error) {
	in.Name, in.Proto = f.Name, store.Proto(f.Proto)
	first, last, isRange := strings.Cut(f.Port, "-")
	if in.Port, err = parsePort("public port", first); err != nil {
		return in, err
	}
	if isRange {
		if in.PortEnd, err = parsePort("public port", last); err != nil {
			return in, err
		}
	}
	target := f.Target
	if target == "custom" {
		target = f.Address
	}
	if target == "" {
		return in, errors.New("choose a device")
	}
	if in.Target, err = netip.ParseAddr(target); err != nil {
		return in, fmt.Errorf("%q is not a valid address", target)
	}
	if f.TargetPort != "" {
		if in.TargetPort, err = parsePort("device port", f.TargetPort); err != nil {
			return in, err
		}
	}
	return in, nil
}

func parsePort(what, s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%s: %q is not a number between 1 and 65535", what, s)
	}
	return uint16(n), nil
}

func (s *Server) forwardNew(w http.ResponseWriter, _ *http.Request) {
	s.render(w, http.StatusOK, "forward", forwardForm{View: s.panel.View(time.Now()), Proto: "tcp", Action: "/forwards"})
}

func (s *Server) forwardDialog(w http.ResponseWriter, r *http.Request) {
	name := map[string]string{"edit": "forward", "delete": "forward-delete"}[r.PathValue("dialog")]
	if name == "" {
		http.NotFound(w, r)
		return
	}
	v := s.panel.View(time.Now())
	rule, err := v.Forward(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	f := forwardForm{View: v, Rule: rule, Name: rule.Name, Proto: string(rule.Proto), Port: rule.Ports(),
		Target: rule.Target.String(), Action: r.URL.Path}
	if rule.Behind {
		f.Target, f.Address = "custom", rule.Target.String()
	}
	if rule.TargetPort != 0 {
		f.TargetPort = strconv.Itoa(int(rule.TargetPort))
	}
	s.render(w, http.StatusOK, name, f)
}

func (s *Server) forwardAdd(w http.ResponseWriter, r *http.Request) {
	s.forwardSave(w, r, s.panel.AddForward)
}

func (s *Server) forwardEdit(w http.ResponseWriter, r *http.Request) {
	s.forwardSave(w, r, func(in panel.ForwardInput) error { return s.panel.EditForward(r.PathValue("id"), in) })
}

func (s *Server) forwardSave(w http.ResponseWriter, r *http.Request, save func(panel.ForwardInput) error) {
	f := readForwardForm(r)
	in, err := f.input()
	if err == nil {
		err = save(in)
	}
	if err != nil {
		s.log.Warn("action failed", "form", "forward", "err", err)
		f.Error, f.View = err.Error(), s.panel.View(time.Now())
		f.Rule, _ = f.View.Forward(r.PathValue("id"))
		s.render(w, errorCode(err, http.StatusUnprocessableEntity), "forward", f)
		return
	}
	s.log.Info("port forwarding saved", "name", in.Name, "port", f.Port, "proto", in.Proto, "target", in.Target)
	s.done(w)
}

func (s *Server) forwardEnabled(w http.ResponseWriter, r *http.Request) {
	s.simple(w, s.panel.SetForwardEnabled(r.PathValue("id"), r.PostFormValue("enabled") == "true"))
}

func (s *Server) forwardDelete(w http.ResponseWriter, r *http.Request) {
	s.simple(w, s.panel.DeleteForward(r.PathValue("id")))
}

func errorCode(err error, fallback int) int {
	if errors.Is(err, panel.ErrNotFound) || errors.Is(err, panel.ErrNoForward) {
		return http.StatusNotFound
	}
	return fallback
}
