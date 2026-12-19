package vitnum_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	vitnum "github.com/widgrensit/vitnum-go"
)

func ExampleClient_Send() {
	client, err := vitnum.New("https://vitnum.example.eu", vitnum.WithKeyEnv("VITNUM_KEY"))
	if err != nil {
		fmt.Println(err)
		return
	}
	receipt, err := client.Send(context.Background(), vitnum.Event{
		EventID:    vitnum.NewEventID(),
		AISystem:   "claims-triage",
		Kind:       "model.call",
		OccurredAt: time.Now(),
	})
	var e *vitnum.Error
	switch {
	case errors.Is(err, vitnum.ErrUnauthorized):
		fmt.Println("check the key")
	case errors.As(err, &e):
		fmt.Println(e.Kind, e.Reason)
	case err == nil:
		fmt.Println(receipt.SequenceNum, receipt.EventHash)
	}
}

func ExampleCommitmentOf() {
	key := bytes.Repeat([]byte{0x0b}, 32)
	hash, err := vitnum.CommitmentOf(key, map[string]any{
		"b": 1,
		"a": 2,
		"c": map[string]any{"z": nil, "y": []any{3, 2, 1}},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(hash)
	// Output: 96bf9cebaadda837504b93cd68b523dc842a2c780bab851c9a9029f835548baf
}
