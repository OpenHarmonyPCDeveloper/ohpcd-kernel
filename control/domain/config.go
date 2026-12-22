package domain

import (
	"fmt"
	"regexp"
	"sync"
)

// ConfigDecl：一个功能包读的配置项（进程环境变量）的声明。功能包登记自己读的配置项时用，装配层把它交给这里
// （RegisterConfig）。这个类型放在这里而不是配置包里，理由同任务状态的登记（StatusDecl）：功能包的登记内容不引用内核的
// 业务包。
//
// 读配置项的代码各归各：内核的配置（control.Settings）读内核自己的项，功能包读自己在这里声明的项（取值用 control.Lookup），
// 必填与否由功能包自己的 CheckConfig 校验。内核按这里的声明打码（control.SecretConfig、control.MaskConfig、
// control.CheckMasked）：打印配置项的值时，声明为密钥的项换成星号；进程启动时核对每一个声明为密钥的项的值没有出现在
// 启动摘要与启动告警里，出现了就不启动。
type ConfigDecl struct {
	// Env：环境变量的全名：以 OHPCD_ 开头，后面是大写字母、数字、下划线。
	Env string
	// Required：必须设置。没有设置时进程不启动（功能包在自己的 CheckConfig 里校验并报错）。
	Required bool
	// Sensitive：值是密钥。内核按它打码与核对（见上面的说明）；功能包自己打日志、报错时也不打印它的值。
	Sensitive bool
}

var (
	configMu      sync.RWMutex
	configEnvName = regexp.MustCompile(`^OHPCD_[A-Z][A-Z0-9_]*$`)
	// configOwnerOf：功能包登记的配置项归哪个功能包。内核自己的配置项不在这张表里。
	configOwnerOf = map[string]string{}
	// configDecls：功能包登记的配置项声明，按登记的内容。
	configDecls = map[string]ConfigDecl{}
	// featureConfigs：功能包登记的配置项，按登记的先后。
	featureConfigs []string
)

// RegisterConfig：登记一个功能包读的配置项。名字必须是带 OHPCD_ 前缀的环境变量名；同一个名字登记两次、两次的归属与
// 声明都相同，是重复登记，不算错（装配会重复做，测试也反复装配）；归属或声明不同就返回错误，一个也不登记。
//
// 这里不核对内核自己有没有同名的配置项：内核的配置项不是登记来的，那一步在装配层做（`control/app` 的测试
// TestFeatureConfig 把登记的与内核读的逐个对过）。
func RegisterConfig(owner string, decls []ConfigDecl) error {
	if owner == "" {
		return fmt.Errorf("登记配置项的功能包没有名字")
	}
	configMu.Lock()
	defer configMu.Unlock()
	earlier := map[string]ConfigDecl{}
	for _, d := range decls {
		knownOwner, seen := configOwnerOf[d.Env]
		prev, repeated := earlier[d.Env]
		switch {
		case !configEnvName.MatchString(d.Env):
			return fmt.Errorf("%s 登记的配置项 %q 不是带 OHPCD_ 前缀的环境变量名", owner, d.Env)
		case repeated && prev != d:
			return fmt.Errorf("配置项 %s 在 %s 的登记里写了两遍、声明不同", d.Env, owner)
		case seen && knownOwner != owner:
			return fmt.Errorf("配置项 %s 已经登记给 %s，%s 不能再登记", d.Env, knownOwner, owner)
		case seen && configDecls[d.Env] != d:
			return fmt.Errorf("配置项 %s 已经登记过，%s 要改它的声明（必填与否、是不是密钥）", d.Env, owner)
		}
		earlier[d.Env] = d
	}
	for _, d := range decls {
		if _, seen := configOwnerOf[d.Env]; !seen {
			featureConfigs = append(featureConfigs, d.Env)
		}
		configOwnerOf[d.Env] = owner
		configDecls[d.Env] = d
	}
	return nil
}

// ConfigDeclOf：一个功能包登记的配置项的声明。内核自己的配置项（与没登记过的名字）返回 false。
func ConfigDeclOf(env string) (ConfigDecl, bool) {
	configMu.RLock()
	defer configMu.RUnlock()
	d, ok := configDecls[env]
	return d, ok
}

// ConfigOwner：登记了这个配置项的功能包；内核自己的配置项（与没登记过的名字）返回空串。
func ConfigOwner(env string) string {
	configMu.RLock()
	defer configMu.RUnlock()
	return configOwnerOf[env]
}

// FeatureConfigs：功能包登记的配置项，按登记的先后。
func FeatureConfigs() []ConfigDecl {
	configMu.RLock()
	defer configMu.RUnlock()
	out := make([]ConfigDecl, 0, len(featureConfigs))
	for _, env := range featureConfigs {
		out = append(out, configDecls[env])
	}
	return out
}
