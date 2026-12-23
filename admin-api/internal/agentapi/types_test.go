package agentapi

import (
	"encoding/json"
	"testing"
)

func TestQueueEntryAcceptsStringsAndNumbers(t *testing.T) {
	// postqueue(1) documents string members, but the numeric ones are emitted
	// as numbers by some builds, so both have to decode.
	line := `{"queue_name":"deferred","queue_id":"3XyZ1","arrival_time":"1700000000",` +
		`"message_size":1234,"forced_expire":"false","sender":"a@example.com",` +
		`"recipients":[{"address":"b@elsewhere.test","delay_reason":"connect timed out"}]}`

	var entry QueueEntry
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if entry.QueueName != "deferred" || entry.QueueID != "3XyZ1" {
		t.Errorf("unexpected identity: %+v", entry)
	}
	if entry.ArrivalTime != 1700000000 {
		t.Errorf("arrival time = %d", entry.ArrivalTime)
	}
	if entry.MessageSize != 1234 {
		t.Errorf("message size = %d", entry.MessageSize)
	}
	if entry.ForcedExpire {
		t.Error("forced_expire should be false")
	}
	if len(entry.Recipients) != 1 || entry.Recipients[0].Address != "b@elsewhere.test" {
		t.Errorf("unexpected recipients: %+v", entry.Recipients)
	}
	if entry.Recipients[0].DelayReason != "connect timed out" {
		t.Errorf("delay reason = %q", entry.Recipients[0].DelayReason)
	}
}

func TestFlexTypesRejectGarbage(t *testing.T) {
	var n FlexInt
	if err := json.Unmarshal([]byte(`"not a number"`), &n); err == nil {
		t.Error("expected an error for a non-numeric integer")
	}
	var b FlexBool
	if err := json.Unmarshal([]byte(`"maybe"`), &b); err == nil {
		t.Error("expected an error for a non-boolean value")
	}
}

func TestFlexTypesAcceptNull(t *testing.T) {
	var n FlexInt
	if err := json.Unmarshal([]byte(`null`), &n); err != nil {
		t.Errorf("null integer: %v", err)
	}
	if n != 0 {
		t.Errorf("null should decode to 0, got %d", n)
	}
	var b FlexBool
	if err := json.Unmarshal([]byte(`null`), &b); err != nil {
		t.Errorf("null boolean: %v", err)
	}
	if b {
		t.Error("null should decode to false")
	}
}
