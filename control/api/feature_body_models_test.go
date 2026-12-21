package api

import (
	"strings"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydvalid"
)

// 请求体模型按归属登记（功能包的模型随功能包登记）的测试：不连库。

// 请求体模型的登记：登记了的按类名取得到；与内核的或别的功能包的重名是登记错误；同一个功能包重复登记不算错；
// 经功能包登记（RegisterFeature）与直接登记是同一个登记处。
func TestRegisterBodyModels(t *testing.T) {
	one := &pydvalid.Model{Name: "FeatureOneBody", Fields: []pydvalid.Field{pydvalid.Req("x", TStr)}}
	sameName := &pydvalid.Model{Name: "FeatureOneBody"}
	if err := RegisterBodyModels("one", one); err != nil {
		t.Fatalf("登记功能包的请求体模型：%v", err)
	}
	if BodyModel("FeatureOneBody") != one {
		t.Fatal("登记了的请求体模型按类名没有取到")
	}
	// 同一个功能包重复登记：不算错，先前登记的那一个不变
	if err := RegisterBodyModels("one", sameName); err != nil || BodyModel("FeatureOneBody") != one {
		t.Fatalf("同一个功能包重复登记应当不算错，得到 %v（取到 %p）", err, BodyModel("FeatureOneBody"))
	}
	// 别的功能包来登记同一个类名：错误里写出两个功能包
	err := RegisterBodyModels("two", sameName)
	if err == nil || !containsAll(err.Error(), "two", "FeatureOneBody", "one") {
		t.Fatalf("别的功能包登记同一个类名应当报错，得到 %v", err)
	}
	// 与内核的重名：错误里写出是内核的
	err = RegisterBodyModels("two", &pydvalid.Model{Name: "RepoMemberBody"})
	if err == nil || !containsAll(err.Error(), "two", "RepoMemberBody", "内核") {
		t.Fatalf("与内核的请求体模型重名应当报错，得到 %v", err)
	}
	for _, bad := range []struct {
		what  string
		owner string
		model *pydvalid.Model
	}{
		{"没有给功能包的名字", "", one},
		{"没有给模型", "two", nil},
		{"模型没有类名", "two", &pydvalid.Model{}},
	} {
		if err := RegisterBodyModels(bad.owner, bad.model); err == nil {
			t.Errorf("%s：应当报错", bad.what)
		}
	}
	// 没有这个名字的模型
	if BodyModel("NoSuchBody") != nil {
		t.Error("没有登记的类名不应当取到模型")
	}
	// 经功能包登记：同一个登记处；登记出错时错误里带上功能包的名字
	svc := &Services{}
	via := &pydvalid.Model{Name: "FeatureTwoBody"}
	if err := svc.RegisterFeature(Feature{Name: "two", BodyModels: []*pydvalid.Model{via}}); err != nil {
		t.Fatalf("经功能包登记请求体模型：%v", err)
	}
	if BodyModel("FeatureTwoBody") != via {
		t.Fatal("经功能包登记的请求体模型按类名没有取到")
	}
	err = svc.RegisterFeature(Feature{Name: "three", BodyModels: []*pydvalid.Model{sameName}})
	if err == nil || !containsAll(err.Error(), "three", "FeatureOneBody") {
		t.Fatalf("经功能包登记重名的模型应当报错，得到 %v", err)
	}

}

// containsAll：s 里是不是包含 parts 的每一段。
func containsAll(s string, parts ...string) bool {
	for _, part := range parts {
		if !strings.Contains(s, part) {
			return false
		}
	}
	return true
}
