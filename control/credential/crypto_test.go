package credential

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// credential/crypto（原实现的单元测试的移植 + 与 Python 版的金样互证）。
//
// 不变量（crypto.go 模块文档）：
//
//	K1 往返                    → TestRoundtrip / TestMatchesPrimitives / TestDecryptRowsFromPython
//	K2 换密钥 / 改字节解不开    → TestRejects / TestDecryptErrorsMatchPython
//	K3 key_id 只由 master 决定  → TestKeyId / TestHKDFMatchesPython
//	K4 每次加密 iv / 密文都不同  → TestFreshIv

// 单元测试夹具（与原实现的单元测试相同），不是凭证。
var (
	master        = "unit-test-master-key-" + strings.Repeat("m", 40)
	otherMaster   = "another-master-key-" + strings.Repeat("n", 40)
	unicodeMaster = "主密钥" + strings.Repeat("m", 30)
)

var hex12 = regexp.MustCompile(`^[0-9a-f]{12}$`)

func encrypt(t *testing.T, plaintext []byte, m string) (ciphertext, iv []byte, keyID string) {
	t.Helper()
	ciphertext, iv, keyID, err := Encrypt(plaintext, m)
	if err != nil {
		t.Fatalf("encrypt(%q): %v", plaintext, err)
	}
	return ciphertext, iv, keyID
}

func expectCryptoError(t *testing.T, fn func() error) *domain.Error {
	t.Helper()
	err := fn()
	var de *domain.Error
	if !errors.As(err, &de) {
		t.Fatalf("想要 CryptoError，得到 %T %v", err, err)
	}
	if de.Code != CodeCredentialCryptoError || de.Status != 500 {
		t.Fatalf("CryptoError 的 code/status = %q/%d，想要 %q/500", de.Code, de.Status, CodeCredentialCryptoError)
	}
	return de
}

// ═════════════════════════════════════════════════════════════
// K1 往返
// ═════════════════════════════════════════════════════════════

func TestDecryptInvertsEncrypt(t *testing.T) {
	for _, plaintext := range []string{
		"ghp_16 CharactersToken0123456789abcdef",
		"sk-live-中文-密钥-😀",
		"line1\nline2\r\n\ttab",
		`quotes " and ' and \ backslash`,
		strings.Repeat("x", 65536),
		"\x00\x01\x7f",
		"",
	} {
		ciphertext, iv, keyID := encrypt(t, []byte(plaintext), master)
		got, err := Decrypt(ciphertext, iv, keyID, master)
		if err != nil {
			t.Fatalf("decrypt(encrypt(%q…)): %v", plaintext[:min(len(plaintext), 12)], err)
		}
		if got != plaintext {
			t.Fatalf("往返后明文变了：长度 %d → %d", len(plaintext), len(got))
		}
	}
}

func TestMasterKeyWithUnicode(t *testing.T) {
	ciphertext, iv, keyID := encrypt(t, []byte("p"), unicodeMaster)
	got, err := Decrypt(ciphertext, iv, keyID, unicodeMaster)
	if err != nil || got != "p" {
		t.Fatalf("中文主密钥往返: %q %v", got, err)
	}
}

func TestDeriveKeyIsDeterministicAnd32Bytes(t *testing.T) {
	first, _ := DeriveKey(master)
	second, _ := DeriveKey(master)
	if KeyBytes != 32 || IVBytes != 12 || TagBytes != 16 {
		t.Fatalf("常量不是规格书里的值：%d / %d / %d", KeyBytes, IVBytes, TagBytes)
	}
	if !bytes.Equal(first, second) || len(first) != 32 {
		t.Fatalf("DeriveKey 不确定或长度不是 32：%d / %d 字节", len(first), len(second))
	}
}

func TestSaltAndInfoAreTheSpecValues(t *testing.T) {
	if HKDFInfo != "ohpcd-credential-store-v1" || HKDFSalt == "" {
		t.Fatalf("HKDF 的 info / salt 不是规格书里的值：%q / %q", HKDFInfo, HKDFSalt)
	}
}

// 不经过被测模块的 Decrypt：拿金样里 Python 派生出的密钥直接走 AES-GCM 原语，解 Go 版加密的结果。
func TestCiphertextDecryptsWithReferenceKeyAndNoAAD(t *testing.T) {
	g := loadGolden(t)
	var ref []byte
	for _, row := range g.Crypto.HKDF {
		if row.Master == master {
			ref = unhex(t, row.KeyHex)
		}
	}
	if ref == nil {
		t.Fatal("金样里没有夹具主密钥的派生结果")
	}
	plaintext := "Independent decryption path"
	ciphertext, iv, _ := encrypt(t, []byte(plaintext), master)
	block, err := aes.NewCipher(ref)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	got, err := aead.Open(nil, iv, ciphertext, nil)
	if err != nil {
		t.Fatalf("参考密钥解不开 Go 版的密文: %v", err)
	}
	if string(got) != plaintext {
		t.Fatalf("解出的明文不对：%q", got)
	}
}

func TestEncryptLayoutIsCiphertextPlusTagAndIv(t *testing.T) {
	plaintext := "0123456789abcdef0123456789abcdef"
	ciphertext, iv, _ := encrypt(t, []byte(plaintext), master)
	if len(ciphertext) != 48 {
		t.Fatalf("ciphertext 长度 %d，想要 %d（正文 + %d 字节 tag）", len(ciphertext), len(plaintext)+TagBytes, TagBytes)
	}
	if len(iv) != 12 {
		t.Fatalf("iv 长度 %d，想要 12", len(iv))
	}
}

// 密钥是 HKDF 派生出来的，不是主密钥字节的前 32 位。
func TestMasterKeyIsNotUsedDirectlyAsAESKey(t *testing.T) {
	ciphertext, iv, _ := encrypt(t, []byte("p"), master)
	raw := []byte(master)[:32]
	block, err := aes.NewCipher(raw)
	if err != nil {
		t.Fatal(err)
	}
	aead, _ := cipher.NewGCM(block)
	if _, err := aead.Open(nil, iv, ciphertext, nil); err == nil {
		t.Fatal("拿主密钥前 32 位当 AES 密钥居然解开了")
	}
}

// ═════════════════════════════════════════════════════════════
// K2 换密钥 / 改字节 → 解不开
// ═════════════════════════════════════════════════════════════

func TestOtherMasterCannotDecrypt(t *testing.T) {
	ciphertext, iv, keyID := encrypt(t, []byte("top-secret"), master)
	err := expectCryptoError(t, func() error {
		_, err := Decrypt(ciphertext, iv, keyID, otherMaster)
		return err
	})
	if !strings.Contains(err.Message, "key_id") {
		t.Fatalf("换主密钥的报错里没提 key_id：%q", err.Message)
	}
}

func TestKeyIdMismatchReportsBothFingerprints(t *testing.T) {
	ciphertext, iv, keyID := encrypt(t, []byte("top-secret"), master)
	current, _ := KeyIDOf(otherMaster)
	err := expectCryptoError(t, func() error {
		_, err := Decrypt(ciphertext, iv, keyID, otherMaster)
		return err
	})
	if fmt.Sprint(err.Details) != fmt.Sprint(map[string]any{"stored_key_id": keyID, "current_key_id": current}) {
		t.Fatalf("details = %v，想要两个指纹", err.Details)
	}
}

// 把行里的 key_id 改成「当前密钥」的指纹骗过第一关：AES-GCM 的 tag 仍会拦下。
func TestForgedKeyIdStillCannotDecrypt(t *testing.T) {
	ciphertext, iv, _ := encrypt(t, []byte("top-secret"), master)
	forged, _ := KeyIDOf(otherMaster)
	expectCryptoError(t, func() error {
		_, err := Decrypt(ciphertext, iv, forged, otherMaster)
		return err
	})
}

func TestCiphertextBitFlipped(t *testing.T) {
	ciphertext, iv, keyID := encrypt(t, []byte("top-secret"), master)
	for _, position := range []int{0, len(ciphertext) / 2, len(ciphertext) - 1} { // 正文、中间、tag
		broken := append([]byte(nil), ciphertext...)
		broken[position] ^= 0x01
		expectCryptoError(t, func() error {
			_, err := Decrypt(broken, iv, keyID, master)
			return err
		})
	}
}

func TestIvBitFlipped(t *testing.T) {
	ciphertext, iv, keyID := encrypt(t, []byte("top-secret"), master)
	broken := append([]byte(nil), iv...)
	broken[3] ^= 0x01
	expectCryptoError(t, func() error {
		_, err := Decrypt(ciphertext, broken, keyID, master)
		return err
	})
}

// 同样的明文、不同的 nonce：tag 对不上。
func TestIvFromAnotherEncryption(t *testing.T) {
	ciphertext, _, keyID := encrypt(t, []byte("top-secret"), master)
	_, iv2, _ := encrypt(t, []byte("top-secret"), master)
	expectCryptoError(t, func() error {
		_, err := Decrypt(ciphertext, iv2, keyID, master)
		return err
	})
}

func TestCiphertextShorterThanTag(t *testing.T) {
	keyID, _ := KeyIDOf(master)
	for _, blob := range [][]byte{{}, []byte("short"), bytes.Repeat([]byte("x"), 15)} {
		expectCryptoError(t, func() error {
			_, err := Decrypt(blob, make([]byte, 12), keyID, master)
			return err
		})
	}
}

func TestIvNot12Bytes(t *testing.T) {
	ciphertext, _, keyID := encrypt(t, []byte("top-secret"), master)
	for _, n := range []int{0, 11, 13} {
		expectCryptoError(t, func() error {
			_, err := Decrypt(ciphertext, make([]byte, n), keyID, master)
			return err
		})
	}
}

func TestErrorIsControlErrorWith500(t *testing.T) {
	ciphertext, iv, keyID := encrypt(t, []byte("top-secret"), master)
	err := expectCryptoError(t, func() error {
		_, err := Decrypt(ciphertext, iv, keyID, otherMaster)
		return err
	})
	var _ *domain.Error = err // isinstance(err, ControlError)
}

func TestErrorNeverContainsPlaintextOrMaster(t *testing.T) {
	ciphertext, iv, keyID := encrypt(t, []byte("top-secret"), master)
	err := expectCryptoError(t, func() error {
		_, err := Decrypt(ciphertext, iv, keyID, otherMaster)
		return err
	})
	rendered := err.Message + fmt.Sprint(err.Details)
	for _, secret := range []string{"top-secret", master, otherMaster} {
		if strings.Contains(rendered, secret) {
			t.Fatalf("报错里带出了不该出现的内容（长度 %d 的那一段）", len(secret))
		}
	}
}

// ═════════════════════════════════════════════════════════════
// K3 key_id 只由 master 决定
// ═════════════════════════════════════════════════════════════

func TestKeyIdIsFirst12HexOfSha256OfMaster(t *testing.T) {
	sum := sha256.Sum256([]byte(master))
	want := hex.EncodeToString(sum[:])[:12]
	if got, _ := KeyIDOf(master); got != want {
		t.Fatalf("key_id = %q，想要 %q", got, want)
	}
}

func TestKeyIdStableAcrossCallsAndEncryptions(t *testing.T) {
	want, _ := KeyIDOf(master)
	for i := 0; i < 5; i++ {
		if _, _, got := encrypt(t, []byte("p"), master); got != want {
			t.Fatalf("第 %d 次加密的 key_id = %q，想要 %q", i, got, want)
		}
	}
}

func TestKeyIdDiffersPerMaster(t *testing.T) {
	a, _ := KeyIDOf(master)
	b, _ := KeyIDOf(otherMaster)
	if a == b {
		t.Fatalf("两把主密钥的 key_id 相同：%q", a)
	}
}

func TestKeyIdShapeIs12LowercaseHex(t *testing.T) {
	got, _ := KeyIDOf(master)
	if !hex12.MatchString(got) {
		t.Fatalf("key_id %q 不是 12 位小写十六进制", got)
	}
}

func TestTinyChangeInMasterChangesKeyIdAndKey(t *testing.T) {
	near := master[:len(master)-1] + "a" // 夹具末位是 m
	if master[len(master)-1] == 'a' {
		near = master[:len(master)-1] + "b"
	}
	a, _ := KeyIDOf(near)
	b, _ := KeyIDOf(master)
	ka, _ := DeriveKey(near)
	kb, _ := DeriveKey(master)
	if a == b || bytes.Equal(ka, kb) {
		t.Fatal("主密钥改一位，key_id 或密钥没变")
	}
}

// ═════════════════════════════════════════════════════════════
// K4 每次加密都是新的 iv
// ═════════════════════════════════════════════════════════════

func TestSamePlaintextGivesDifferentIvAndCiphertext(t *testing.T) {
	ct1, iv1, kid1 := encrypt(t, []byte("same"), master)
	ct2, iv2, kid2 := encrypt(t, []byte("same"), master)
	if bytes.Equal(ct1, ct2) || bytes.Equal(iv1, iv2) {
		t.Fatal("同一明文加密两次，iv 或密文相同")
	}
	if kid1 != kid2 {
		t.Fatal("key_id 只由 master 决定，与明文 / iv 无关")
	}
}

func TestFiftyEncryptionsHaveFiftyDistinctIvs(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		_, iv, _ := encrypt(t, []byte("same"), master)
		seen[string(iv)] = true
	}
	if len(seen) != 50 {
		t.Fatalf("50 次加密只有 %d 个不同的 iv", len(seen))
	}
}

func TestCiphertextDoesNotContainPlaintext(t *testing.T) {
	plaintext := "0123456789abcdef0123456789abcdef" // 32 字节，正文足够长
	ciphertext, iv, keyID := encrypt(t, []byte(plaintext), master)
	if bytes.Contains(ciphertext, []byte(plaintext)) || bytes.Contains(iv, []byte(plaintext)) || strings.Contains(keyID, plaintext) {
		t.Fatal("密文 / iv / key_id 里出现了明文")
	}
}

// ═════════════════════════════════════════════════════════════
// 入参
// ═════════════════════════════════════════════════════════════

func TestMasterMustBeNonEmptyString(t *testing.T) {
	var ve *py.ValueError
	if _, _, _, err := Encrypt([]byte("p"), ""); !errors.As(err, &ve) || ve.Msg != "master must be a non-empty string" {
		t.Fatalf("Encrypt 空主密钥: %v", err)
	}
	if _, err := DeriveKey(""); !errors.As(err, &ve) {
		t.Fatalf("DeriveKey 空主密钥: %v", err)
	}
	if _, err := KeyIDOf(""); !errors.As(err, &ve) {
		t.Fatalf("KeyIDOf 空主密钥: %v", err)
	}
	// 是 ValueError（编程错误），不是业务错误
	err := func() error {
		_, err := Decrypt(make([]byte, 32), make([]byte, 12), "abc", "")
		return err
	}()
	var de *domain.Error
	if !errors.As(err, &ve) || errors.As(err, &de) {
		t.Fatalf("Decrypt 空主密钥: %v", err)
	}
}

// ═════════════════════════════════════════════════════════════
// 与 Python 版的金样互证
// ═════════════════════════════════════════════════════════════

func TestGoldenCounts(t *testing.T) {
	g := loadGolden(t)
	if n := len(g.Crypto.HKDF); n != 6 {
		t.Errorf("hkdf 行数 %d，想要 6", n)
	}
	if n := len(g.Crypto.Decrypt); n != 8 {
		t.Errorf("decrypt 行数 %d，想要 8", n)
	}
	if n := len(g.Crypto.Errors); n != 6 {
		t.Errorf("crypto 错误行数 %d，想要 6", n)
	}
}

// HKDF 派生与 key_id 指纹：Python 版（cryptography 的 HKDF）算出来的就是答案。
func TestHKDFMatchesPython(t *testing.T) {
	for _, row := range loadGolden(t).Crypto.HKDF {
		key, err := DeriveKey(row.Master)
		if err != nil {
			t.Fatalf("DeriveKey(%q…): %v", row.Master[:min(len(row.Master), 8)], err)
		}
		if hex.EncodeToString(key) != row.KeyHex {
			t.Errorf("master %q… 的派生密钥与 Python 不同", row.Master[:min(len(row.Master), 8)])
		}
		if got, _ := KeyIDOf(row.Master); got != row.KeyID {
			t.Errorf("master %q… 的 key_id = %q，Python 是 %q", row.Master[:min(len(row.Master), 8)], got, row.KeyID)
		}
	}
}

// Python 版（固定 nonce）加密的行，Go 版必须解回原文——Python 版写进库里的密文，Go 版要读得懂。
func TestDecryptRowsFromPython(t *testing.T) {
	for _, row := range loadGolden(t).Crypto.Decrypt {
		got, err := Decrypt(unhex(t, row.CiphertextHex), unhex(t, row.NonceHex), row.KeyID, row.Master)
		if row.Roundtrip {
			if err != nil {
				t.Errorf("第 %d 字节的明文：Python 解得开、Go 解不开: %v", len(row.PlaintextHex)/2, err)
				continue
			}
			if hex.EncodeToString([]byte(got)) != row.PlaintextHex {
				t.Errorf("第 %d 字节的明文：Go 解出的与原文不同", len(row.PlaintextHex)/2)
			}
			continue
		}
		var de *domain.Error
		if !errors.As(err, &de) || de.Message != row.Error || de.Code != CodeCredentialCryptoError || de.Status != 500 {
			t.Errorf("Python 报 %q，Go 报 %v", row.Error, err)
		}
	}
}

// 六种「解不开」的情形：code / 状态 / 文案 / details 与 Python 逐字一致。
func TestDecryptErrorsMatchPython(t *testing.T) {
	for _, row := range loadGolden(t).Crypto.Errors {
		if row.Unexpected != "" {
			t.Fatalf("%s：Python 版没报错（%s）", row.Name, row.Unexpected)
		}
		got, err := Decrypt(unhex(t, row.CiphertextHex), unhex(t, row.NonceHex), row.KeyID, row.Master)
		if err == nil {
			t.Errorf("%s：Go 版解开了 %q", row.Name, got)
			continue
		}
		var de *domain.Error
		if !errors.As(err, &de) {
			t.Errorf("%s：不是业务错误：%T %v", row.Name, err, err)
			continue
		}
		if de.Code != row.Code || de.Status != row.HTTPStatus || de.Message != row.Message {
			t.Errorf("%s：Go (%q, %d, %q) ≠ Python (%q, %d, %q)", row.Name, de.Code, de.Status, de.Message, row.Code, row.HTTPStatus, row.Message)
		}
		if fmt.Sprint(de.Details) != fmt.Sprint(row.Details) {
			t.Errorf("%s：details Go %v ≠ Python %v", row.Name, de.Details, row.Details)
		}
	}
}
