package generator

import (
	"encoding/base64"
	"fmt"
	"strconv"

	"github.com/metacubex/mihomo/component/ech"
	"github.com/metacubex/mihomo/transport/sudoku"
	"github.com/metacubex/mihomo/transport/sudoku/tsudoku/session"
	"github.com/metacubex/mihomo/transport/vless/encryption"

	"github.com/gofrs/uuid/v5"
)

func Main(args []string) {
	if len(args) < 1 {
		panic("Using: generate uuid/ss-password/reality-keypair/wg-keypair/ech-keypair/vless-mlkem768/vless-x25519/sudoku-keypair/sudoku-v2-keypair/sudoku-v2-user")
	}
	switch args[0] {
	case "uuid":
		newUUID, err := uuid.NewV4()
		if err != nil {
			panic(err)
		}
		fmt.Println(newUUID.String())
	case "ss-password":
		if len(args) != 2 {
			panic("Using: generate ss-password <128|256|512>")
		}
		bits, err := strconv.Atoi(args[1])
		if err != nil || (bits != 128 && bits != 256 && bits != 512) {
			panic("Using: generate ss-password <128|256|512>")
		}
		password, err := GenShadowsocksPassword(bits)
		if err != nil {
			panic(err)
		}
		fmt.Println(password)
	case "reality-keypair":
		privateKey, err := GenX25519PrivateKey()
		if err != nil {
			panic(err)
		}
		fmt.Println("PrivateKey: " + base64.RawURLEncoding.EncodeToString(privateKey.Bytes()))
		fmt.Println("PublicKey: " + base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes()))
	case "wg-keypair":
		privateKey, err := GenX25519PrivateKey()
		if err != nil {
			panic(err)
		}
		fmt.Println("PrivateKey: " + base64.StdEncoding.EncodeToString(privateKey.Bytes()))
		fmt.Println("PublicKey: " + base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes()))
	case "ech-keypair":
		if len(args) < 2 {
			panic("Using: generate ech-keypair <plain_server_name>")
		}
		configBase64, keyPem, err := ech.GenECHConfig(args[1])
		if err != nil {
			panic(err)
		}
		fmt.Println("Config:", configBase64)
		fmt.Println("Key:", keyPem)
	case "vless-mlkem768":
		var seed string
		if len(args) > 1 {
			seed = args[1]
		}
		seedBase64, clientBase64, hash32Base64, err := encryption.GenMLKEM768(seed)
		if err != nil {
			panic(err)
		}
		fmt.Println("Seed: " + seedBase64)
		fmt.Println("Client: " + clientBase64)
		fmt.Println("Hash32: " + hash32Base64)
		fmt.Println("-----------------------")
		fmt.Println("      Lazy-Config      ")
		fmt.Println("-----------------------")
		fmt.Printf("[Server] decryption: \"mlkem768x25519plus.native.600s.%s\"\n", seedBase64)
		fmt.Printf("[Client] encryption: \"mlkem768x25519plus.native.0rtt.%s\"\n", clientBase64)
	case "vless-x25519":
		var privateKey string
		if len(args) > 1 {
			privateKey = args[1]
		}
		privateKeyBase64, passwordBase64, hash32Base64, err := encryption.GenX25519(privateKey)
		if err != nil {
			panic(err)
		}
		fmt.Println("PrivateKey: " + privateKeyBase64)
		fmt.Println("Password: " + passwordBase64)
		fmt.Println("Hash32: " + hash32Base64)
		fmt.Println("-----------------------")
		fmt.Println("      Lazy-Config      ")
		fmt.Println("-----------------------")
		fmt.Printf("[Server] decryption: \"mlkem768x25519plus.native.600s.%s\"\n", privateKeyBase64)
		fmt.Printf("[Client] encryption: \"mlkem768x25519plus.native.0rtt.%s\"\n", passwordBase64)
	case "sudoku-keypair":
		privateKey, publicKey, err := sudoku.GenKeyPair()
		if err != nil {
			panic(err)
		}
		// Output: Available Private Key for client, Master Public Key for server
		fmt.Println("PrivateKey: " + privateKey)
		fmt.Println("PublicKey: " + publicKey)
	case "sudoku-v2-keypair":
		privateKey, publicKey := session.GenerateKey()
		fmt.Println("PrivateKey: " + privateKey)
		fmt.Println("PublicKey: " + publicKey)
		fmt.Println("-----------------------")
		fmt.Println("      Lazy-Config      ")
		fmt.Println("-----------------------")
		fmt.Printf("[Server] key: \"%s\"\n", privateKey)
		fmt.Printf("[Client] server-key: \"%s\"\n", publicKey)
	case "sudoku-v2-user":
		// a user's private key, and its credential for the server
		privateKey, _ := session.GenerateKey()
		credential, err := session.Credential(privateKey)
		if err != nil {
			panic(err)
		}
		fmt.Println("PrivateKey: " + privateKey)
		fmt.Println("Credential: " + credential)
		fmt.Println("-----------------------")
		fmt.Println("      Lazy-Config      ")
		fmt.Println("-----------------------")
		fmt.Printf("[Server] users: [{key: \"%s\"}]\n", credential)
		fmt.Printf("[Client] key: \"%s\"\n", privateKey)
	}
}
