package cage

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
)

func TestYubiKeyPluginMessagesGuidePinThenTouch(t *testing.T) {
	if got, want := pluginSecretInputMessage("yubikey"), "enter the YubiKey PIN, then touch the YubiKey when it blinks"; got != want {
		t.Fatalf("pluginSecretInputMessage() = %q, want %q", got, want)
	}
	if got, want := pluginWaitMessage("yubikey"), "touch the YubiKey when it blinks"; got != want {
		t.Fatalf("pluginWaitMessage() = %q, want %q", got, want)
	}
}

func TestPluginMessagesKeepGenericFallbacks(t *testing.T) {
	if got, want := pluginSecretInputMessage("se"), "age-plugin-se needs secure input"; got != want {
		t.Fatalf("pluginSecretInputMessage() = %q, want %q", got, want)
	}
	if got, want := pluginWaitMessage("se"), "age-plugin-se is waiting for hardware or user confirmation"; got != want {
		t.Fatalf("pluginWaitMessage() = %q, want %q", got, want)
	}
}

func TestReadAgeIdentitiesRejectsInsecurePermissions(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	identityFile := filepath.Join(t.TempDir(), "test.identity")
	if err := os.WriteFile(identityFile, []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	makeInsecurePermissions(t, identityFile, 0o644)

	_, err = readAgeIdentities(identityFile)
	if err == nil {
		t.Fatal("readAgeIdentities accepted group-readable identity file")
	}
	if !strings.Contains(err.Error(), "accessible by group or others") {
		t.Fatalf("error = %q, want permission error", err)
	}
}

func TestEncryptDecryptWithSingleNativeIdentity(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	identityFile := filepath.Join(t.TempDir(), "test.identity")
	identityData := []byte("# public key: " + identity.Recipient().String() + "\n" + identity.String() + "\n")
	if err := writeSecretFile(identityFile, identityData); err != nil {
		t.Fatal(err)
	}

	ciphertext, err := encryptWithSingleIdentity([]byte("secret"), identityFile)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := decryptWithIdentityFile(ciphertext, identityFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "secret" {
		t.Fatalf("plaintext = %q", plaintext)
	}
}

func TestEncryptWithSingleIdentityUsesPublicRecipientComment(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	encryptionIdentityFile := filepath.Join(dir, "encrypt.identity")
	encryptionData := []byte("# public key: " + identity.Recipient().String() + "\nnot an age identity\n")
	if err := writeSecretFile(encryptionIdentityFile, encryptionData); err != nil {
		t.Fatal(err)
	}

	ciphertext, err := encryptWithSingleIdentity([]byte("secret"), encryptionIdentityFile)
	if err != nil {
		t.Fatal(err)
	}

	decryptionIdentityFile := filepath.Join(dir, "decrypt.identity")
	decryptionData := []byte("# public key: " + identity.Recipient().String() + "\n" + identity.String() + "\n")
	if err := writeSecretFile(decryptionIdentityFile, decryptionData); err != nil {
		t.Fatal(err)
	}
	plaintext, err := decryptWithIdentityFile(ciphertext, decryptionIdentityFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "secret" {
		t.Fatalf("plaintext = %q", plaintext)
	}
}

func TestEncryptWithSingleIdentityRequiresPublicRecipientComment(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	identityFile := filepath.Join(t.TempDir(), "test.identity")
	if err := writeSecretFile(identityFile, []byte(identity.String()+"\n")); err != nil {
		t.Fatal(err)
	}

	_, err = encryptWithSingleIdentity([]byte("secret"), identityFile)
	if err == nil {
		t.Fatal("encryptWithSingleIdentity accepted an identity file without a public recipient comment")
	}
	if !strings.Contains(err.Error(), "no public recipient comment") {
		t.Fatalf("error = %q, want missing public recipient comment", err)
	}
}

func TestEncryptDecryptWithLegacyX25519Identity(t *testing.T) {
	identity := legacyX25519IdentityForTest(t)
	recipient := identity.Recipient().String()
	identityFile := filepath.Join(t.TempDir(), "legacy.identity")
	identityData := []byte("# public key: " + recipient + "\n" + identity.String() + "\n")
	if err := writeSecretFile(identityFile, identityData); err != nil {
		t.Fatal(err)
	}

	recipients, err := readIdentityFilePublicRecipients(identityFile)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(recipients, []string{recipient}) {
		t.Fatalf("recipients = %q, want [%q]", recipients, recipient)
	}
	ciphertext, err := encryptWithSingleIdentity([]byte("secret"), identityFile)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := decryptWithIdentityFile(ciphertext, identityFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "secret" {
		t.Fatalf("plaintext = %q", plaintext)
	}
}

func TestLegacyX25519RecipientCommentNeedsItsIdentity(t *testing.T) {
	identity := legacyX25519IdentityForTest(t)
	other := legacyX25519IdentityForTest(t)
	identityFile := filepath.Join(t.TempDir(), "legacy.identity")
	identityData := []byte("# public key: " + identity.Recipient().String() + "\n" + other.String() + "\n")
	if err := writeSecretFile(identityFile, identityData); err != nil {
		t.Fatal(err)
	}

	recipients, err := readIdentityFilePublicRecipients(identityFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(recipients) != 0 {
		t.Fatalf("recipients = %q, want none without the matching identity", recipients)
	}
	_, err = encryptWithSingleIdentity([]byte("secret"), identityFile)
	if err == nil || !strings.Contains(err.Error(), "no public recipient comment") {
		t.Fatalf("error = %v, want missing public recipient comment", err)
	}
}

func TestParseAgeRecipientUsesNativeHybridTagRecipients(t *testing.T) {
	decapsulationKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A tagpq recipient encodes the ML-KEM-768 key followed by the uncompressed P-256 point.
	publicKey := append(decapsulationKey.EncapsulationKey().Bytes(), privateKey.PublicKey().Bytes()...)
	expected, err := tag.NewHybridRecipient(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	encoding := plugin.EncodeRecipient("tagpq", publicKey)
	if encoding != expected.String() || !strings.HasPrefix(encoding, "age1tagpq1") {
		t.Fatalf("encoding = %q, want age1tagpq1 recipient %q", encoding, expected.String())
	}

	recipient, err := parseAgeRecipient(encoding)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := recipient.(*tag.Recipient); !ok {
		t.Fatalf("recipient type = %T, want *tag.Recipient", recipient)
	}
}

func TestClassicTagRecipientsNeedTagPlugin(t *testing.T) {
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := privateKey.PublicKey().Bytes()
	// Tagged recipients encode the compressed P-256 point.
	compressed := append([]byte{2 + publicKey[len(publicKey)-1]&1}, publicKey[1:33]...)
	encoding := plugin.EncodeRecipient("tag", compressed)
	identityFile := filepath.Join(t.TempDir(), "tag.identity")
	if err := writeSecretFile(identityFile, []byte("# public key: "+encoding+"\n")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())

	recipient, err := parseAgeRecipient(encoding)
	if err != nil {
		t.Fatal(err)
	}
	if !recipientUsesPlugin(recipient) {
		t.Fatalf("recipient type = %T, want a plugin recipient", recipient)
	}
	_, err = encryptWithSingleIdentity([]byte("secret"), identityFile)
	if err == nil || !strings.Contains(err.Error(), "age1tag1 recipients are not post-quantum") {
		t.Fatalf("error = %v, want the post-quantum tag hint", err)
	}
}

// legacyX25519IdentityForTest returns a random X25519 identity. age 1.4.0 still parses these
// identities but deprecates generating them.
func legacyX25519IdentityForTest(t *testing.T) *age.X25519Identity {
	t.Helper()
	secretKey := make([]byte, 32)
	if _, err := rand.Read(secretKey); err != nil {
		t.Fatal(err)
	}
	identity, err := age.ParseX25519Identity(strings.ToUpper(bech32EncodeForTest("age-secret-key-", secretKey)))
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

const bech32CharsetForTest = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32EncodeForTest encodes data with the BIP 173 checksum that age key encodings use.
func bech32EncodeForTest(hrp string, data []byte) string {
	var values []uint32
	var accumulator, bits uint32
	for _, b := range data {
		accumulator = (accumulator<<8 | uint32(b)) & 0xffff
		bits += 8
		for bits >= 5 {
			bits -= 5
			values = append(values, accumulator>>bits&31)
		}
	}
	if bits > 0 {
		values = append(values, accumulator<<(5-bits)&31)
	}

	checksumInput := make([]uint32, 0, 2*len(hrp)+1+len(values)+6)
	for i := range len(hrp) {
		checksumInput = append(checksumInput, uint32(hrp[i])>>5)
	}
	checksumInput = append(checksumInput, 0)
	for i := range len(hrp) {
		checksumInput = append(checksumInput, uint32(hrp[i])&31)
	}
	checksumInput = append(checksumInput, values...)
	checksumInput = append(checksumInput, 0, 0, 0, 0, 0, 0)
	polymod := bech32PolymodForTest(checksumInput) ^ 1
	for i := range 6 {
		values = append(values, polymod>>(5*(5-i))&31)
	}

	var out strings.Builder
	out.WriteString(hrp)
	out.WriteByte('1')
	for _, value := range values {
		out.WriteByte(bech32CharsetForTest[value])
	}
	return out.String()
}

func bech32PolymodForTest(values []uint32) uint32 {
	generator := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	checksum := uint32(1)
	for _, value := range values {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ value
		for i := range 5 {
			if (top>>i)&1 == 1 {
				checksum ^= generator[i]
			}
		}
	}
	return checksum
}
