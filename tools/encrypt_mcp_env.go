package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

func main() {
	// ARTEX secret key from keys/secret.key (base64 encoded 32 bytes)
	secretKeyB64 := "1x85HO/tJwOtiErrcCquHN0ivYI9CZn4NBewsCkhUsk="

	// Decode the secret key
	key, err := base64.StdEncoding.DecodeString(secretKeyB64)
	if err != nil {
		fmt.Printf("Failed to decode secret key: %v\n", err)
		return
	}

	if len(key) != 32 {
		fmt.Printf("Invalid key length: expected 32 bytes, got %d\n", len(key))
		return
	}

	// The AAD for mcp_servers.env column
	aad := "mcp_servers.env"

	// User's actual Mythic API token (updated)
	actualToken := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE3OTY2NzMwODQsImlhdCI6MTc5NjY1ODY4NCwidXNlcl9pZCI6MSwiYXV0aCI6ImFwaSIsImV2ZW50c3RlcGluc3RhbmNlX2lkIjowLCJhcGl0b2tlbnNfaWQiOjI3LCJvcGVyYXRpb25faWQiOjB9.77Dbde3T20vZfz40wL1AUNTRx8qKbrHrwA8tYC6GtrY"

	// Create the env JSON that Mythic expects
	// Based on docs, Mythic expects: Authorization: Bearer <token>
	envJSON := fmt.Sprintf(`{"Authorization":"Bearer %s"}`, actualToken)

	// Encrypt using the same algorithm as ARTEX (AES-256-GCM with nonce)
	block, err := aes.NewCipher(key)
	if err != nil {
		fmt.Printf("Failed to create cipher: %v\n", err)
		return
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		fmt.Printf("Failed to create AEAD: %v\n", err)
		return
	}

	nonce := make([]byte, aead.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		fmt.Printf("Failed to generate nonce: %v\n", err)
		return
	}

	ciphertext := aead.Seal(nonce, nonce, []byte(envJSON), []byte(aad))

	// Format as ARTEX expects: enc:v1:<base64>
	encryptedValue := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)

	// Final JSON envelope
	finalJSON := fmt.Sprintf(`{"__artex_enc":"%s"}`, encryptedValue)

	fmt.Println("=== Encrypted Environment Data for Mythic MCP ===")
	fmt.Println()
	fmt.Println("Original JSON:", envJSON)
	fmt.Println()
	fmt.Println("Encrypted value to insert into database:")
	fmt.Println(finalJSON)
	fmt.Println()
	fmt.Println("SQL UPDATE statement:")
	fmt.Printf("UPDATE mcp_servers SET env = '%s' WHERE name = 'Mythic';\n", strings.ReplaceAll(finalJSON, "'", "''"))
}
