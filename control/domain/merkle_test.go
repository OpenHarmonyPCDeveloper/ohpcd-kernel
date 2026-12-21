package domain

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Merkle 根的纯逻辑。
//
// referenceMerkle 是一份与被测函数写法不同的独立实现（先补位成偶数再逐层归并），两者互证；
// 常量则直接对照 Python 的 hashlib。

const (
	// hashlib.sha256(b"ohpcd-control/audit/genesis/v1").hexdigest()
	genesis = "9374d31353e57e167f7c9d19f778a0af727a3c1c8ee067ff4b8fea7733b31434"
	// hashlib.sha256(b"").hexdigest()
	emptyRoot = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func hexLeaf(i int) string { return SHA256Hex([]byte("leaf-" + string(rune('0'+i)))) }

// referenceMerkle：参考实现——每层把叶子数补成偶数（末位复制一份），两两归并。
func referenceMerkle(leaves []string) string {
	level := append([]string(nil), leaves...)
	sort.Strings(level)
	if len(level) == 0 {
		return emptyRoot
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([]string, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			next = append(next, SHA256Hex([]byte(level[i]+level[i+1])))
		}
		level = next
	}
	return level[0]
}

var leaf8 = func() []string {
	out := make([]string, 8)
	for i := range out {
		out[i] = hexLeaf(i)
	}
	return out
}()

func TestGenesisAndEmptyRootConstants(t *testing.T) {
	if GenesisHash != genesis {
		t.Fatalf("GENESIS_HASH = %s", GenesisHash)
	}
	if GenesisDomain != "ohpcd-control/audit/genesis/v1" {
		t.Fatalf("GENESIS_DOMAIN = %q", GenesisDomain)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(GenesisHash) {
		t.Fatalf("GENESIS_HASH not 64 lowercase hex: %s", GenesisHash)
	}
	if EmptyRoot != emptyRoot {
		t.Fatalf("EMPTY_ROOT = %s", EmptyRoot)
	}
	// 有意不用 sha256(b"")：两个语义不同的值不该长得一样
	if GenesisHash == EmptyRoot {
		t.Fatal("genesis must differ from empty merkle root")
	}
}

func TestSHA256Hex(t *testing.T) {
	// hashlib.sha256(b"abc") / hashlib.sha256(b"leaf-0") / sha256("中文".encode())
	if got := SHA256Hex([]byte("abc")); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256(abc) = %s", got)
	}
	if got := hexLeaf(0); got != "d2dbf006f96dd05044a8f63d8f118f23925ba4cc5750f8b6c8e287fd506c8188" {
		t.Fatalf("sha256(leaf-0) = %s", got)
	}
	if got := SHA256Hex([]byte("中文")); got != "72726d8818f693066ceb69afa364218b692e62ea92b385782363780f47529c21" {
		t.Fatalf("sha256(中文) = %s", got)
	}
}

func TestMerkleEmptyAndSingle(t *testing.T) {
	if got := MerkleRoot(nil); got != EmptyRoot {
		t.Fatalf("nil root = %s", got)
	}
	if got := MerkleRoot([]string{}); got != EmptyRoot {
		t.Fatalf("empty root = %s", got)
	}
	if got := MerkleRoot([]string{leaf8[0]}); got != leaf8[0] {
		t.Fatalf("single leaf = %s", got)
	}
}

func TestMerkleTwoLeavesPairUp(t *testing.T) {
	// 叶子先升序排序再配对：传入顺序反过来也是同一个根
	pair := []string{leaf8[0], leaf8[1]}
	sort.Strings(pair)
	want := SHA256Hex([]byte(pair[0] + pair[1]))
	if got := MerkleRoot([]string{leaf8[0], leaf8[1]}); got != want {
		t.Fatalf("root = %s, want %s", got, want)
	}
	if got := MerkleRoot([]string{leaf8[1], leaf8[0]}); got != want {
		t.Fatalf("reversed root = %s, want %s", got, want)
	}
}

func TestMerkleOddCountLastLeafPairsWithItself(t *testing.T) {
	// 排序后 [a, b, c]：第一层 = [h(a,b), h(c,c)]，根 = h(h(a,b), h(c,c))
	leaves := append([]string(nil), leaf8[:3]...)
	sort.Strings(leaves)
	want := SHA256Hex([]byte(SHA256Hex([]byte(leaves[0]+leaves[1])) + SHA256Hex([]byte(leaves[2]+leaves[2]))))
	if got := MerkleRoot(append([]string(nil), leaf8[:3]...)); got != want {
		t.Fatalf("root = %s, want %s", got, want)
	}
}

func TestMerkleFiveLeavesTwoOddLevels(t *testing.T) {
	// 5 → 3 → 2 → 1：第一层末位 e 与自身配对，第二层 h(e,e) 又与自身配对
	leaves := append([]string(nil), leaf8[:5]...)
	sort.Strings(leaves)
	h := func(a, b string) string { return SHA256Hex([]byte(a + b)) }
	l1 := []string{h(leaves[0], leaves[1]), h(leaves[2], leaves[3]), h(leaves[4], leaves[4])}
	l2 := []string{h(l1[0], l1[1]), h(l1[2], l1[2])}
	if got := MerkleRoot(append([]string(nil), leaf8[:5]...)); got != h(l2[0], l2[1]) {
		t.Fatalf("root = %s", got)
	}
}

func TestMerkleMatchesReferenceImplementation(t *testing.T) {
	for _, count := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 33} {
		leaves := make([]string, count)
		for i := range leaves {
			leaves[i] = hexLeaf(i)
		}
		if got, want := MerkleRoot(leaves), referenceMerkle(leaves); got != want {
			t.Errorf("count=%d: root = %s, reference = %s", count, got, want)
		}
	}
}

func TestMerkleRootIsOrderIndependent(t *testing.T) {
	roots := map[string]bool{}
	var permute func([]string, int)
	permute = func(a []string, k int) {
		if k == len(a) {
			roots[MerkleRoot(a)] = true
			return
		}
		for i := k; i < len(a); i++ {
			a[k], a[i] = a[i], a[k]
			permute(a, k+1)
			a[k], a[i] = a[i], a[k]
		}
	}
	permute(append([]string(nil), leaf8[:4]...), 0)
	if len(roots) != 1 {
		t.Fatalf("roots = %v", roots)
	}
}

func TestMerkleRootIsDeterministic(t *testing.T) {
	if MerkleRoot(leaf8) != MerkleRoot(leaf8) {
		t.Fatal("root not deterministic")
	}
}

func TestMerkleChangingOneLeafChangesTheRoot(t *testing.T) {
	base := MerkleRoot(leaf8)
	tampered := append([]string(nil), leaf8...)
	tampered[5] = SHA256Hex([]byte("tampered"))
	if MerkleRoot(tampered) == base {
		t.Fatal("root must change")
	}
}

func TestMerkleDoesNotMutateInput(t *testing.T) {
	leaves := []string{leaf8[2], leaf8[0], leaf8[1]}
	before := strings.Join(leaves, ",")
	MerkleRoot(leaves)
	if strings.Join(leaves, ",") != before {
		t.Fatalf("input mutated: %v", leaves)
	}
}
