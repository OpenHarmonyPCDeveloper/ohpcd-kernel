// Package credential：凭证库。
//
// 包里的文件各管一段：
//
//	crypto.go     AES-256-GCM 封装（HKDF 派生密钥、key_id 指纹）
//	tokens.go     HMAC-SHA256 紧凑令牌（工位令牌 / 任务级 scoped 令牌）
//	service.go    入参校验、返回类型、小工具（不连库）
//	service_pg.go 凭证库的存取、授权、令牌签发与吊销（SQL 与十个函数）
//
// 加密与签名的结果必须与 Python 版逐字节兼容（字节级的格式兼容）：库里已有 Python 版写入的密文，Go 版要解得开；
// Python 版签发出去、现在还在用的令牌，Go 版要认得。
package credential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"unicode/utf8"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// crypto.go 的不变量：
//
//	K1 Decrypt(Encrypt(p, m), m) == p，对任意字节（含中文、emoji、空串）
//	K2 换一把主密钥解不开；改密文或 iv 的任何一个字节解不开
//	K3 key_id 只由 master 决定：同 master 同 key_id，异 master 异 key_id
//	K4 同一明文加密两次，iv 与 ciphertext 都不同

const (
	// HKDFInfo / HKDFSalt：固定的 info 与 salt。固定 salt 不提供额外随机性，只做域分隔——随机性全部来自
	// 主密钥本身（配置层要求 >= 32 字节）与每次加密新生成的 nonce。
	HKDFInfo = "ohpcd-credential-store-v1"
	HKDFSalt = "ohpcd-credential-store-salt-v1"

	KeyBytes = 32
	IVBytes  = 12
	TagBytes = 16
	// KeyIDChars：key_id 的位数——sha256(master) 十六进制的前 12 位，随每行密文保存。换了主密钥之后旧行的
	// key_id 对不上当前密钥，Decrypt 直接报「密钥不符」；迁移脚本也能按 key_id 找出还没重加密的行。
	KeyIDChars = 12
)

// CodeCredentialCryptoError：解密失败的错误码。服务端的密钥或数据出了问题（500）——
// 不该报成 401：持有合法 scoped 令牌的工位换不到明文，不是工位的错，更不该让它去换凭证。
const CodeCredentialCryptoError = "credential_crypto_error"

// CryptoError：CryptoError（ControlError 子类，500）。
func CryptoError(format string, args ...any) *domain.Error {
	return domain.New(fmt.Sprintf(format, args...)).WithCode(CodeCredentialCryptoError).WithStatus(500)
}

// masterBytes：master 不是非空字符串是调用方的编程错误（Python 的 ValueError）。
func masterBytes(master string) ([]byte, error) {
	if master == "" {
		return nil, &py.ValueError{Msg: "master must be a non-empty string"}
	}
	return []byte(master), nil
}

// DeriveKey：主密钥 → 32 字节 AES 密钥（HKDF-SHA256）。确定性的：同 master 必得同密钥。
// 加密密钥不直接用主密钥：同一把主密钥在别处的用法与凭证库之间互不串用。
func DeriveKey(master string) ([]byte, error) {
	ikm, err := masterBytes(master)
	if err != nil {
		return nil, err
	}
	return hkdfSHA256(ikm, []byte(HKDFSalt), []byte(HKDFInfo), KeyBytes), nil
}

// KeyIDOf：主密钥指纹：sha256(master) 十六进制的前 12 位。
func KeyIDOf(master string) (string, error) {
	ikm, err := masterBytes(master)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(ikm)
	return hex.EncodeToString(sum[:])[:KeyIDChars], nil
}

// hkdfSHA256：RFC 5869 的 HKDF（extract 再 expand），Hash = HMAC-SHA256。
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	// extract：PRK = HMAC-SHA256(salt, IKM)
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)
	// expand：T(i) = HMAC(PRK, T(i-1) || info || i)，从 1 起，T(0) 为空
	var okm, t []byte
	for counter := byte(1); len(okm) < length; counter++ {
		block := hmac.New(sha256.New, prk)
		block.Write(t)
		block.Write(info)
		block.Write([]byte{counter})
		t = block.Sum(nil)
		okm = append(okm, t...)
	}
	return okm[:length]
}

// Encrypt：加密明文，返回 (ciphertext, iv, key_id)。ciphertext 已含 16 字节 GCM tag（AESGCM.encrypt 的布局）；
// iv 是 12 字节随机 nonce。
func Encrypt(plaintext []byte, master string) (ciphertext, iv []byte, keyID string, err error) {
	key, err := DeriveKey(master)
	if err != nil {
		return nil, nil, "", err
	}
	iv = make([]byte, IVBytes)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, "", err
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, nil, "", err
	}
	keyID, err = KeyIDOf(master)
	if err != nil {
		return nil, nil, "", err
	}
	return aead.Seal(nil, iv, plaintext, nil), iv, keyID, nil
}

// Decrypt：解密一行密文，返回明文（UTF-8）。
//
// 先比对 key_id：存下来的指纹与当前主密钥不符就立刻报错，不去碰 AES——错误信息直接指出
// 「这一行是别的密钥加密的」，轮换时一眼能看出问题在哪。
func Decrypt(ciphertext, iv []byte, keyID, master string) (string, error) {
	key, err := DeriveKey(master)
	if err != nil {
		return "", err
	}
	current, err := KeyIDOf(master)
	if err != nil {
		return "", err
	}
	if keyID != current {
		return "", CryptoError("key_id 不符：密文由 %s 加密，当前主密钥是 %s", py.ReprStr(keyID), py.ReprStr(current)).
			WithDetails(map[string]any{"stored_key_id": keyID, "current_key_id": current})
	}
	if len(ciphertext) < TagBytes || len(iv) != IVBytes {
		return "", CryptoError("密文或 iv 残缺，无法解密")
	}
	aead, err := newGCM(key)
	if err != nil {
		return "", err
	}
	plaintext, err := aead.Open(nil, iv, ciphertext, nil)
	if err != nil {
		return "", CryptoError("解密失败：认证标签不符（密文或 iv 被改动）")
	}
	if !utf8.Valid(plaintext) {
		return "", CryptoError("解密失败：明文不是合法 UTF-8")
	}
	return string(plaintext), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
