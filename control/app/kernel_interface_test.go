package app

// 内核不认识任何一个功能包（设计文档 docs/server-split.md）：内核的非测试代码不引用任何功能包的仓库，测试小件 pgtest 只出现在
// 测试文件与两个测试小件包（control/apitest、control/apptest）里。功能包一侧「引用的内核包都在《内核的代码接口》（docs/kernel-code-interface.md）的清单里」的检查在各自的仓库里。

import (
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	kernelModule = "github.com/OpenHarmonyPCDeveloper/ohpcd-kernel"
	// testKit：内核的测试小件，只有测试文件与测试小件包能引用。
	testKit = "pgtest"
)

// testKitDirs：给别的包的测试用的小件包（不是 _test.go 文件，别的包才引用得到）。
var testKitDirs = []string{"control/apitest", "control/apptest"}

// featureModules：功能包的仓库（模块路径）。内核的任何文件都不引用它们。
var featureModules = []string{
	"github.com/OpenHarmonyPCDeveloper/ohpcd-ci",
	"github.com/OpenHarmonyPCDeveloper/ohpcd-ai",
	"github.com/OpenHarmonyPCDeveloper/ohpcd",
}

func TestKernelImportsNoFeatureRepository(t *testing.T) {
	root := filepath.Join("..", "..")
	// 整套交叉测试只把测试二进制与测试数据放到测试机上，不带源码，这项检查在那边没有源码可扫：看不到模块的 go.mod 就跳过。
	// 本机的门禁对着完整的源码运行，照常检查。
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Skipf("这里没有模块的源码，跳过：%v", err)
	}
	kernelImports := map[string]bool{}
	var walk func(dir string) error
	walk = func(dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			full := filepath.Join(dir, e.Name())
			if e.IsDir() {
				// 不放 Go 源码的目录：版本库、测试数据、拆分前的迁移文件
				if e.Name() == ".git" || e.Name() == "testdata" || e.Name() == "legacy" {
					continue
				}
				if err := walk(full); err != nil {
					return err
				}
				continue
			}
			if !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			isTest := strings.HasSuffix(e.Name(), "_test.go")
			rel, err := filepath.Rel(root, full)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			f, err := parser.ParseFile(token.NewFileSet(), full, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return err
				}
				for _, module := range featureModules {
					if !isTest && (p == module || strings.HasPrefix(p, module+"/")) {
						t.Errorf("%s 不是测试文件，却引用了功能包的仓库 %s", rel, module)
					}
				}
				if p != kernelModule && !strings.HasPrefix(p, kernelModule+"/") {
					continue
				}
				target := strings.TrimPrefix(strings.TrimPrefix(p, kernelModule), "/")
				if target == testKit && !isTest && !slices.Contains(testKitDirs, path.Dir(rel)) {
					t.Errorf("%s 不是测试文件，也不在测试小件包里，却引用了 %s", rel, testKit)
					continue
				}
				if !isTest {
					kernelImports[target] = true
				}
			}
		}
		return nil
	}
	if err := walk(root); err != nil {
		t.Fatalf("扫描失败：%v", err)
	}
	// 对照：确实扫到了内核里引用自己别的包的代码
	for _, want := range []string{"control", "control/domain", "py"} {
		if !kernelImports[want] {
			t.Fatalf("内核的代码应当引用自己的 %s 包，实际没有扫到（扫到的包：%v）", want, slices.Sorted(maps.Keys(kernelImports)))
		}
	}
}
