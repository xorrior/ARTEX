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

	// Mythic credentials
	username := "mythic_admin"
	password := "3gljx3mKxBofUTr"

	// For HTTP Basic Auth, encode as base64("username:password")
	authString := username + ":" + password
	encodedAuth := base64.StdEncoding.EncodeToString([]byte(authString))
	envJSON := fmt.Sprintf(`{"Authorization":"Basic %s"}`, encodedAuth)

	// Encrypt using AES-256-GCM with nonce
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

	fmt.Println("=== Encrypted Environment Data for Mythic MCP (HTTP Basic Auth) ===")
	fmt.Println()
	fmt.Println("Mythic Credentials:")
	fmt.Printf("  Username: %s\n", username)
	fmt.Printf("  Password: %s\n", password)
	fmt.Println()
	fmt.Println("Original JSON:", envJSON)
	fmt.Println()
	fmt.Println("Encrypted value to insert into database:")
	fmt.Println(finalJSON)
	fmt.Println()
	fmt.Println("=== Mythic MCP Server Configuration ===")
	fmt.Println()
	fmt.Println("Mythic Credentials:")
	fmt.Printf("  Username: %s\n", username)
	fmt.Printf("  Password: %s\n", password)
	fmt.Println()
	fmt.Println("MCP Server URL: http://100.97.126.50:3333/mcp")
	fmt.Println("Authentication: HTTP Basic Auth (stored encrypted in mcp_servers.env)")
	fmt.Println()
	fmt.Println("Encrypted env value to insert into database:")
	fmt.Println(finalJSON)
	fmt.Println()
	fmt.Println("SQL INSERT statement for Mythic MCP server:")
	fmt.Printf("INSERT INTO mcp_servers (name, transport, url, env, enabled)\n")
	fmt.Printf("VALUES ('Mythic', 'http', 'http://100.97.126.50:3333/mcp', '%s', true);\n", strings.ReplaceAll(finalJSON, "'", "''"))
	fmt.Println()
	fmt.Println("SQL UPDATE statement (if Mythic server already exists):")
	fmt.Printf("UPDATE mcp_servers SET env = '%s' WHERE name = 'Mythic';\n", strings.ReplaceAll(finalJSON, "'", "''"))
}
