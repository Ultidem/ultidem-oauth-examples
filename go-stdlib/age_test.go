package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAgeGroups(t *testing.T) {
	group := func(level string, answer any) any {
		return map[string]any{"verification": map[string]any{"assurance_level": level}, "claims": map[string]any{"age_over_18": answer}}
	}
	if ageLevel([]any{group("high", 1), group("substantial", true), group("low", true)}) != "substantial" || ageLevel(group("low", true)) != "low" {
		t.Fatal("expected strongest complete group")
	}
}

func TestAgeSession(t *testing.T) {
	expires := time.Now().Add(time.Hour)
	a := &ageSession{auth: authRequest{state: "age.x", expires: expires}, direct: requestEntry{map[string]any{"nonce": "n"}, expires}}
	var codes, proofs atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, _, ok := a.takeAuth("age.x"); ok {
				codes.Add(1)
			}
			if req, _ := a.takeDirect("n"); req != nil {
				proofs.Add(1)
			}
		})
	}
	wg.Wait()
	if codes.Load() != 1 || proofs.Load() != 1 {
		t.Fatal("request must be consumed exactly once")
	}
	exp := float64(expires.Unix())
	if a.save("low", exp, false, "").Proof != nil {
		t.Fatal("accepted low by default")
	}
	p := a.save("high", exp, false, "").Proof
	if p == nil || p.Exp > time.Now().Unix()+600 || a.save("low", exp, true, "age").Proof != p || a.save("high", float64(0), false, "").Proof != p {
		t.Fatal("lost stronger proof or wrong expiry")
	}
}

func TestAgePresentation(t *testing.T) {
	a := &ageSession{}
	request := map[string]any{"credentials": []any{map[string]any{"facts": []any{"id"}}}}
	disclosed := map[string]any{"over_18": true}
	c := map[string]any{"fact": "id", "name": "age_estimate", "assuranceLevel": "low", "exp": float64(time.Now().Unix() + 120), "disclosed": disclosed}
	verdict := verifyResult{OK: true, Sub: "user", Credentials: []map[string]any{c}}
	if a.presentation("user", request, true, verdict).Proof != nil {
		t.Fatal("accepted boolean instead of number")
	}
	disclosed["over_18"] = float64(1)
	if a.presentation("user", request, false, verdict).Proof != nil {
		t.Fatal("ignored saved choice")
	}
	if a.presentation("other", request, true, verdict).Reason != "SUBJECT_NOT_SIGNED_IN_USER" {
		t.Fatal("accepted different subject")
	}
	c["fact"] = "other"
	if a.presentation("user", request, true, verdict).Proof != nil {
		t.Fatal("accepted unrequested fact")
	}
	c["fact"] = "id"
	if p := a.presentation("user", request, true, verdict).Proof; p == nil || p.Evidence != ", from an age estimate" {
		t.Fatal("missing estimate")
	}
}
