package py

// CPython 3.12 datetime.fromisoformat（C 实现：Modules/_datetimemodule.c）的移植。
// 引擎读控制面给的时间（run / job 的 created_at、started_at…）只用这一个入口；CPython 能解析的
// 这里必须能解析、报错的必须报错，先后比较与耗时才算得出一样的结果。
//
// 照 C 实现的样子按字节走：CPython 把字符串转成 UTF-8 后当 C 字符串用，末尾带 NUL；解析函数
// 每读完一个分量会多读一个字符，到了末尾读到的是 NUL——byteAt 把这个 NUL 补上。
// 纯 Python 镜像（_pydatetime.py）与 C 实现在两处不一样（秒后的 ":" 算分量分隔符、空时间串直接报错），
// 这里按 C 实现来，以 testdata/iso_truth.json 的 171 条真值为准。

import (
	"bytes"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// pyDT：fromisoformat 的结果。wall 是墙上时间（年月日时分秒微秒，位置放在 UTC 上）；
// aware 时 offset 是时区偏移（含偏移里的微秒）。比较大小用 instant()。
type DT struct {
	Wall   time.Time
	Offset time.Duration
	Aware  bool
}

// instant：这个时刻对应的 UTC 时间（naive 当 UTC——与 Python 里 naive 与 aware 不能直接相减一致，
// 调用方按需先判 aware）。
func (d DT) Instant() time.Time {
	if !d.Aware {
		return d.Wall
	}
	return d.Wall.Add(-d.Offset)
}

// fromISO：datetime.fromisoformat(s)。ValueError → false（孤立代理字符编不成 UTF-8 也是 ValueError）。
func FromISO(s string) (DT, bool) {
	// _sanitize_isoformat_str：不足 7 个字符即错；第 7 / 8 / 10 位（按字符数）若是孤立代理字符，
	// 那是日期与时间的分隔符，换成 'T'；别处再有代理字符，往下编 UTF-8 就失败。
	rs := Runes(s)
	if len(rs) < 7 {
		return DT{}, false
	}
	var sb bytes.Buffer
	replaced := false
	for i, r := range rs {
		if !replaced && (i == 7 || i == 8 || i == 10) && utf16.IsSurrogate(r) {
			replaced = true
			sb.WriteByte('T')
			continue
		}
		WriteRune(&sb, r)
	}
	if replaced {
		s = sb.String()
	}
	if !utf8.ValidString(s) {
		return DT{}, false
	}
	buf := []byte(s)

	sep := FindSeparator(buf)
	if sep < 0 {
		return DT{}, false
	}
	year, month, day, ok := ParseISODate(buf, sep)
	if !ok {
		return DT{}, false
	}
	hour, minute, second, micro := 0, 0, 0, 0
	tzoff, tzus := 0, 0
	aware := false
	if len(buf) > sep {
		// 跳过分隔符（任意一个字符；按 UTF-8 首字节算长度）
		i := sep
		switch c := buf[i]; {
		case c&0x80 == 0:
			i++
		case c&0xf0 == 0xe0:
			i += 3
		case c&0xf0 == 0xf0:
			i += 4
		default:
			i += 2
		}
		var rv int
		rv, aware = ParseISOTime(buf[i:], &hour, &minute, &second, &micro, &tzoff, &tzus)
		if rv < 0 {
			return DT{}, false
		}
	}

	// 时区：偏移为零一律 UTC（含 "+00:00.5" 这种只带微秒的）；其余按 timedelta 的规矩归一化，
	// 必须严格落在 -24h 与 +24h 之间。
	var offset time.Duration
	if aware && tzoff != 0 {
		d, sec, us := 0, tzoff, tzus
		NormalizeDSU(&d, &sec, &us)
		if (d == -1 && sec == 0 && us < 1) || d < -1 || d >= 1 {
			return DT{}, false
		}
		offset = time.Duration(sec)*time.Second + time.Duration(us)*time.Microsecond
		if d == -1 {
			offset -= 24 * time.Hour
		}
	}

	// check_date_args / check_time_args
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > DaysInMonth(year, month) {
		return DT{}, false
	}
	if hour > 23 || minute > 59 || second > 59 || micro > 999999 {
		return DT{}, false
	}
	return DT{
		Wall:   time.Date(year, time.Month(month), day, hour, minute, second, micro*1000, time.UTC),
		Offset: offset,
		Aware:  aware,
	}, true
}

// parseTimeDT：引擎的 _parse_time 的前半段——去首尾空白、Z 换成 +00:00 再 fromisoformat。
func ParseTimeDT(value string) (DT, bool) {
	return FromISO(strings.ReplaceAll(Strip(value), "Z", "+00:00"))
}

// parseTime：引擎的 _parse_time——解析不了 → false；没有时区的当 UTC，带时区的换成 UTC 瞬时。
func ParseTime(value string) (time.Time, bool) {
	dt, ok := ParseTimeDT(value)
	if !ok {
		return time.Time{}, false
	}
	return dt.Instant(), true
}

func ByteAt(s []byte, i int) byte {
	if i >= len(s) {
		return 0
	}
	return s[i]
}

func IsDigitByte(c byte) bool { return '0' <= c && c <= '9' }

// parseDigits：读 n 位 ASCII 数字累加到 *v（进来时须为 0）；碰到非数字 → false。
func ParseDigits(s []byte, p int, v *int, n int) (int, bool) {
	for i := 0; i < n; i++ {
		d := int(ByteAt(s, p+i)) - '0'
		if d < 0 || d > 9 {
			return 0, false
		}
		*v = *v*10 + d
	}
	return p + n, true
}

// findSeparator：_find_isoformat_datetime_separator——日期部分到第几个字节为止。
func FindSeparator(s []byte) int {
	n := len(s)
	if n == 7 {
		return 7
	}
	if s[4] == '-' {
		if s[5] == 'W' {
			if n < 8 {
				return -1
			}
			if n > 8 && s[8] == '-' {
				if n == 9 {
					return -1
				}
				if n > 10 && IsDigitByte(s[10]) {
					return 8
				}
				return 10
			}
			return 8
		}
		return 10
	}
	if s[4] == 'W' {
		idx := 7
		for idx < n && IsDigitByte(s[idx]) {
			idx++
		}
		if idx < 9 {
			return idx
		}
		if idx%2 == 0 {
			return 7
		}
		return 8
	}
	return 8
}

// parseISODate：parse_isoformat_date——年月日 / 年周日 / 紧凑写法。
func ParseISODate(s []byte, sep int) (int, int, int, bool) {
	p, year := 0, 0
	ok := false
	if p, ok = ParseDigits(s, p, &year, 4); !ok {
		return 0, 0, 0, false
	}
	usesSep := ByteAt(s, p) == '-'
	if usesSep {
		p++
	}
	if ByteAt(s, p) == 'W' {
		p++
		week := 0
		if p, ok = ParseDigits(s, p, &week, 2); !ok {
			return 0, 0, 0, false
		}
		day := 0 // parseDigits 是累加：有星期几那一位时从 0 起，没有才是 1
		if p < sep {
			if usesSep {
				if ByteAt(s, p) != '-' {
					return 0, 0, 0, false
				}
				p++
			}
			if _, ok = ParseDigits(s, p, &day, 1); !ok {
				return 0, 0, 0, false
			}
		} else {
			day = 1
		}
		return isoToYMD(year, week, day)
	}
	month := 0
	if p, ok = ParseDigits(s, p, &month, 2); !ok {
		return 0, 0, 0, false
	}
	if usesSep {
		if ByteAt(s, p) != '-' {
			return 0, 0, 0, false
		}
		p++
	}
	day := 0
	if _, ok = ParseDigits(s, p, &day, 2); !ok {
		return 0, 0, 0, false
	}
	return year, month, day, true
}

// parseISOTime：parse_isoformat_time → (返回码, 是否带时区)。返回码 < 0 即非法。
// 时间部分 = 时区符号（第一个 Z / + / -）之前的全部；之后是时区。
func ParseISOTime(s []byte, hour, minute, second, micro, tzoff, tzus *int) (int, bool) {
	n := len(s)
	tz := 0
	for {
		if c := ByteAt(s, tz); c == 'Z' || c == '+' || c == '-' {
			break
		}
		tz++
		if tz >= n {
			break
		}
	}
	rv := ParseHMSF(s, 0, tz, hour, minute, second, micro)
	if rv < 0 {
		return rv, false
	}
	if tz == n {
		if rv == 1 {
			return -5, false
		}
		return 0, false
	}
	if s[tz] == 'Z' {
		*tzoff, *tzus = 0, 0
		if ByteAt(s, tz+1) != 0 { // 只看 Z 后面那一个字符
			return -5, false
		}
		return 1, true
	}
	sign := 1
	if s[tz] == '-' {
		sign = -1
	}
	tzHour, tzMinute, tzSecond := 0, 0, 0
	rv = ParseHMSF(s, tz+1, n, &tzHour, &tzMinute, &tzSecond, tzus)
	*tzoff = sign * (tzHour*3600 + tzMinute*60 + tzSecond)
	*tzus *= sign
	if rv != 0 {
		return -5, false
	}
	return 1, true
}

var FractionCorrection = [...]int{100000, 10000, 1000, 100, 10}

// parseHMSF：parse_hh_mm_ss_ff——[HH[:MM[:SS]]][.fff]，时分秒之间有无冒号都可，不能混用。
// 返回 0 表示干净地到头，1 表示后面还剩东西，负数表示非法。
func ParseHMSF(s []byte, start, end int, hour, minute, second, micro *int) int {
	*hour, *minute, *second, *micro = 0, 0, 0, 0
	p := start
	hasSep := true
	comps := [3]*int{hour, minute, second}
	for i := 0; i < 3; i++ {
		ok := false
		if p, ok = ParseDigits(s, p, comps[i], 2); !ok {
			return -3
		}
		c := ByteAt(s, p)
		p++
		if i == 0 {
			hasSep = c == ':'
		}
		if p >= end {
			if c != 0 {
				return 1
			}
			return 0
		}
		if hasSep && c == ':' {
			continue
		}
		if c == '.' || c == ',' {
			break
		}
		if !hasSep {
			p--
			continue
		}
		return -4 // Malformed time separator
	}
	// 小数部分：紧跟着的最多 6 位；再往后的数字丢掉
	remains := end - p
	toParse := remains
	if remains >= 6 {
		toParse = 6
	}
	ok := false
	if p, ok = ParseDigits(s, p, micro, toParse); !ok {
		return -3
	}
	// 走到这儿时 p 一定在 end 之前（C 实现同款判断顺序），toParse 至少是 1；> 0 只是防越界
	if toParse > 0 && toParse < 6 {
		*micro *= FractionCorrection[toParse-1]
	}
	for IsDigitByte(ByteAt(s, p)) {
		p++
	}
	if ByteAt(s, p) != 0 {
		return 1
	}
	return 0
}

// isoToYMD：iso_to_ymd——ISO 年 / 周 / 星期几 → 年月日。
func isoToYMD(year, week, day int) (int, int, int, bool) {
	if week <= 0 || week >= 53 {
		ok53 := false
		if week == 53 { // 只有以周四开头的年份、或闰年且以周三开头，才有第 53 周
			fw := Weekday(year, 1, 1)
			ok53 = fw == 3 || (fw == 2 && IsLeapYear(year))
		}
		if !ok53 {
			return 0, 0, 0, false
		}
	}
	if day <= 0 || day >= 8 {
		return 0, 0, 0, false
	}
	ord := IsoWeek1Monday(year) + (week-1)*7 + day - 1
	y, m, d := OrdToYmd(ord)
	return y, m, d, true
}

func IsLeapYear(y int) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }

var monthLengths = [...]int{0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
var daysBeforeMonths = [...]int{0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}

func DaysInMonth(y, m int) int {
	if m == 2 && IsLeapYear(y) {
		return 29
	}
	return monthLengths[m]
}

// ymdToOrd：0001-01-01 算第 1 天的序号。
func YmdToOrd(y, m, d int) int {
	n := y - 1
	days := n*365 + n/4 - n/100 + n/400 + daysBeforeMonths[m] + d
	if m > 2 && IsLeapYear(y) {
		days++
	}
	return days
}

// ordToYMD：ymdToOrd 的逆（负数也能算，结果交给上层做范围校验）。
func OrdToYmd(ord int) (int, int, int) {
	z := ord - 719163 + 719468 // 距 1970-01-01 的天数再挪到算法用的原点
	era := z / 146097
	if z < 0 {
		era = (z - 146096) / 146097
	}
	doe := z - era*146097
	yoe := (doe - doe/1460 + doe/36524 - doe/146096) / 365
	y := yoe + era*400
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	d := doy - (153*mp+2)/5 + 1
	m := mp + 3
	if mp >= 10 {
		m = mp - 9
	}
	if m <= 2 {
		y++
	}
	return y, m, d
}

// pyWeekday：星期几，周一 = 0。
func Weekday(y, m, d int) int { return (YmdToOrd(y, m, d) + 6) % 7 }

// isoWeek1Monday：当年第 1 周周一的序号（第 1 周 = 第一个含周四的周）。
func IsoWeek1Monday(year int) int {
	first := YmdToOrd(year, 1, 1)
	fw := (first + 6) % 7
	monday := first - fw
	if fw > 3 { // 1 月 1 日是周五 / 六 / 日
		monday += 7
	}
	return monday
}

// floorDivMod：Python 的 // 与 %（向下取整）。
func FloorDivMod(a, b int) (int, int) {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q, a - q*b
}

// normalizeDSU：timedelta 的 (天, 秒, 微秒) 归一化——负数向上借位，秒与微秒落在 [0, 上限) 内。
func NormalizeDSU(d, s, us *int) {
	NormalizePair(s, us, 1000000)
	NormalizePair(d, s, 24*3600)
}

func NormalizePair(hi, lo *int, factor int) {
	if *lo < 0 || *lo >= factor {
		q, r := FloorDivMod(*lo, factor)
		*hi += q
		*lo = r
	}
}
