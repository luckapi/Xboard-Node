package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/cedar2025/xboard-node/internal/credentials"
)

func writeSudokuKey(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, 257))
	if err != nil {
		return err
	}
	if len(data) > 256 {
		return fmt.Errorf("UUID input too long")
	}
	private, public, hash, err := credentials.Sudoku(strings.TrimSpace(string(data)))
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(map[string]string{"private_key": private, "public_key": public, "user_hash": hash})
}
