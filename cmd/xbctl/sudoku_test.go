package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestSudokuKeyCommand(t *testing.T) {
	var output bytes.Buffer
	if err := writeSudokuKey(strings.NewReader("aaaaaaaa-1111-2222-3333-444444444444\n"), &output); err != nil {
		t.Fatal(err)
	}
	var data map[string]string
	if err := json.Unmarshal(output.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if len(data["private_key"]) != 64 || len(data["public_key"]) != 64 || len(data["user_hash"]) != 16 {
		t.Fatalf("invalid key output")
	}
	for _, input := range []string{"", "bad", "00000000-0000-0000-0000-000000000000", strings.Repeat("a", 257)} {
		if err := writeSudokuKey(strings.NewReader(input), &output); err == nil {
			t.Fatalf("accepted invalid UUID input")
		}
	}
}
