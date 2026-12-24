package model

import (
	"reflect"
	"testing"
)

func TestNormalizeWebhookEvents(t *testing.T) {
	got, err := NormalizeWebhookEvents([]string{" Message.Delivered ", "bounce.*", "bounce.*", "user.created"})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	want := []string{"bounce.*", "message.delivered", "user.created"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("normalized = %v, want %v", got, want)
	}

	got, err = NormalizeWebhookEvents([]string{"message.*", "*"})
	if err != nil || !reflect.DeepEqual(got, []string{"*"}) {
		t.Errorf("wildcard normalization = %v, %v; want [*], nil", got, err)
	}

	for _, bad := range [][]string{
		nil,
		{},
		{"  "},
		{"not.an.event"},
		{"bogus.*"},
		{"*foo"},
	} {
		if _, err := NormalizeWebhookEvents(bad); err == nil {
			t.Errorf("NormalizeWebhookEvents(%v) succeeded, want error", bad)
		}
	}
}

func TestWebhookMatches(t *testing.T) {
	cases := []struct {
		patterns []string
		event    string
		want     bool
	}{
		{[]string{"*"}, "message.delivered", true},
		{[]string{"message.*"}, "message.delivered", true},
		{[]string{"message.*"}, "bounce.received", false},
		{[]string{"bounce.received"}, "bounce.received", true},
		{[]string{"BOUNCE.RECEIVED"}, "bounce.received", true},
		{[]string{"message.*"}, "message", false},
		{[]string{"message.*"}, "message_extra.delivered", false},
		{nil, "message.delivered", false},
		{[]string{"*"}, "", false},
	}
	for _, tc := range cases {
		if got := WebhookMatches(tc.patterns, tc.event); got != tc.want {
			t.Errorf("WebhookMatches(%v, %q) = %v, want %v", tc.patterns, tc.event, got, tc.want)
		}
	}
}

func TestSupportedWebhookEventsAreUniqueAndNormalizable(t *testing.T) {
	seen := map[string]bool{}
	for _, info := range SupportedWebhookEvents {
		if info.Type == "" || info.Category == "" || info.Description == "" {
			t.Errorf("incomplete event info: %+v", info)
		}
		if seen[info.Type] {
			t.Errorf("duplicate event type %q", info.Type)
		}
		seen[info.Type] = true
		if _, err := NormalizeWebhookEvents([]string{info.Type}); err != nil {
			t.Errorf("event %q is not accepted by normalization: %v", info.Type, err)
		}
		if _, err := NormalizeWebhookEvents([]string{info.Category + ".*"}); err != nil {
			t.Errorf("category %q is not accepted: %v", info.Category, err)
		}
	}
}
