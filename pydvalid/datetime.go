package pydvalid

import (
	"encoding/json"
	"math"
	"math/big"
	"strconv"
	"time"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/pydjson"
)

// 时间字段（`datetime | None`，lax 模式）。None 原样通过；bool、列表、字典是类型不符；整数、浮点、字符串各走各的：
//
//   - 整数：当作时间戳。落在 i64 里的直接算；超出 i64 的按浮点算，连浮点都放不下的（10**400）是类型不符。
//   - 浮点：NaN 报错，其余按时间戳算。
//   - 字符串：先按 datetime 解析（ISO 8601 的写法，或者时间戳），不行再按 date 解析并取当天 00:00:00
//     （不带时区）；再不行报的是 date 那一路的错误。
//
// 时间戳的规矩都是 speedate 的：绝对值不超过 2*10^10 按秒算，超过按毫秒算；时间戳出来的结果一律带时区（UTC），
// ISO 8601 的写法有没有时区看写法本身；年号 0 的结果 pydantic 不要。
//
// 日历计算照 speedate 的 from_timestamp_calc 逐句移植（先按每年 365 天估年号，再按闰年数往回推），
// 这里不换成 Go 的 time.Date 加减天数：两边的中间量不一样，边界上的日期必须一个一个对得上。

// speedate 的三个常量。
const (
	msWatershed = int64(20_000_000_000)  // 绝对值不超过它按秒算，超过按毫秒算
	unix0000    = int64(-62_167_219_200) // 0000-01-01T00:00:00
	unix9999    = int64(253_402_300_799) // 9999-12-31T23:59:59

	msgDTType = "Input should be a valid datetime"
)

// sdDT：speedate 的 DateTime——年月日时分秒微秒，加上时区偏移（秒）；没有时区是 nil。
type sdDT struct {
	year, month, day            int
	hour, minute, second, micro int
	tz                          *int
}

// sdDate：speedate 的 Date。
type sdDate struct{ year, month, day int }

// sdErr：speedate 的 ParseError 里这里用得到的那几种，文案取自它的 get_documentation()。
type sdErr uint8

const (
	sdOK sdErr = iota
	sdTooShort
	sdExtraCharacters
	sdBadDateTimeSep
	sdBadDateSep
	sdNotExact
	sdBadYear
	sdBadMonth
	sdBadDay
	sdBadMonthRange
	sdBadDayRange
	sdTooSmall
	sdTooLarge
	sdBadTime // 时间部分或时区写坏了：到了 datetime 字段这里只用来判「解析不了」，文案不露面
)

func (e sdErr) doc() string {
	switch e {
	case sdTooShort:
		return "input is too short"
	case sdExtraCharacters:
		return "unexpected extra characters at the end of the input"
	case sdBadDateTimeSep:
		return "invalid datetime separator, expected `T`, `t`, `_` or space"
	case sdBadDateSep:
		return "invalid date separator, expected `-`"
	case sdNotExact:
		return "Timestamp is not an exact date"
	case sdBadYear:
		return "invalid character in year"
	case sdBadMonth:
		return "invalid character in month"
	case sdBadDay:
		return "invalid character in day"
	case sdBadMonthRange:
		return "month value is outside expected range of 1-12"
	case sdBadDayRange:
		return "day value is outside expected range"
	case sdTooSmall:
		return "dates before 0000 are not supported as unix timestamps"
	case sdTooLarge:
		return "dates after 9999 are not supported as unix timestamps"
	}
	return "invalid time"
}

func datetimeOf(v any) (any, []*fault) {
	switch x := v.(type) {
	case string:
		return strDatetime(x)
	case json.Number:
		n, ok := new(big.Int).SetString(string(x), 10)
		if !ok {
			// 带小数点或指数的字面量（请求体里不会有）按浮点处理
			f, err := x.Float64()
			if err != nil {
				return nil, f1("datetime_type", msgDTType)
			}
			return floatDatetime(f)
		}
		if n.IsInt64() {
			d, e := fromTimestamp(n.Int64(), 0)
			if e != sdOK {
				return nil, dtParsing(e)
			}
			return finishDatetime(d)
		}
		// 超出 i64 的整数：先转成浮点再按浮点算
		f, _ := new(big.Float).SetInt(n).Float64()
		if math.IsInf(f, 0) {
			return nil, f1("datetime_type", msgDTType)
		}
		return floatDatetime(f)
	case float64:
		return floatDatetime(x)
	}
	return nil, f1("datetime_type", msgDTType)
}

func dtParsing(e sdErr) []*fault {
	return f1("datetime_parsing", "Input should be a valid datetime, "+e.doc())
}

// floatDatetime：speedate 的 from_float_with_config（Infer 模式）。
func floatDatetime(f float64) (any, []*fault) {
	if math.IsNaN(f) {
		return nil, f1("datetime_parsing", "Input should be a valid datetime, NaN values not permitted")
	}
	d, e := floatFrom(f)
	if e != sdOK {
		return nil, dtParsing(e)
	}
	return finishDatetime(d)
}

// strDatetime：字符串先按 datetime 解析，不行再按 date 解析（取当天 00:00:00，不带时区），再不行报 date 那一路的错误。
// 带孤立代理字符的字符串转不成 Rust 的字符串，两路都轮不到。
func strDatetime(s string) (any, []*fault) {
	if hasLoneSurrogate(s) {
		return nil, f1("string_unicode", msgStringUnicode)
	}
	if d, e := parseDateTimeBytes(s); e == sdOK {
		return finishDatetime(d)
	}
	d, e := parseDateBytes(s)
	if e == sdOK {
		return finishDatetime(sdDT{year: d.year, month: d.month, day: d.day})
	}
	return nil, f1("datetime_from_date_parsing", "Input should be a valid datetime or date, "+e.doc())
}

// finishDatetime：年号 0 的结果 pydantic 不收。
func finishDatetime(d sdDT) (any, []*fault) {
	if d.year == 0 {
		return nil, f1("datetime_parsing", "Input should be a valid datetime, year 0 is out of range")
	}
	return d.value(), nil
}

// value：转成 Go 的值。带时区的是 time.Time（时区就是那个偏移，墙上时间原样不动）；不带时区的是 pydjson.NaiveTime。
func (d sdDT) value() any {
	loc := time.UTC
	if d.tz != nil && *d.tz != 0 {
		loc = time.FixedZone("", *d.tz)
	}
	wall := time.Date(d.year, time.Month(d.month), d.day, d.hour, d.minute, d.second, d.micro*1000, loc)
	if d.tz == nil {
		return pydjson.Naive(wall)
	}
	return wall
}

// ── speedate：时间戳 → 日期时间 ──────────────────────────────────────────────

// watershed：speedate 的 timestamp_watershed——绝对值不超过 2*10^10 的时间戳按秒算，超过的按毫秒算，
// 毫秒里不满一秒的部分换算成微秒。
func watershed(ts int64) (int64, int, sdErr) {
	abs := ts
	if abs < 0 {
		if abs == math.MinInt64 {
			return 0, 0, sdTooSmall // i64::MIN 取不了绝对值
		}
		abs = -abs
	}
	if abs <= msWatershed {
		return ts, 0, sdOK
	}
	seconds, micro := ts/1000, int(ts%1000)*1000
	if micro < 0 {
		seconds--
		micro += 1_000_000
	}
	return seconds, micro, sdOK
}

// fromTimestamp：DateTime::from_timestamp_with_config(ts, micro, Infer)。
func fromTimestamp(ts int64, micro int) (sdDT, sdErr) {
	seconds, extra, e := watershed(ts)
	if e != sdOK {
		return sdDT{}, e
	}
	total := micro + extra
	if total >= 1_000_000 {
		seconds += int64(total / 1_000_000)
		total %= 1_000_000
	}
	date, daySecond, e := fromTimestampCalc(seconds)
	if e != sdOK {
		return sdDT{}, e
	}
	utc := 0
	return sdDT{
		year: date.year, month: date.month, day: date.day,
		hour: daySecond / 3600, minute: (daySecond % 3600) / 60, second: daySecond % 60, micro: total,
		tz: &utc,
	}, sdOK
}

// floatFrom：DateTime::from_float_with_config（Infer 模式）——小数部分换成微秒（按秒算的乘 10^6，按毫秒算的乘 10^3），
// 四舍五入到微秒。
func floatFrom(f float64) (sdDT, sdErr) {
	frac := math.Abs(f - math.Trunc(f))
	micro := frac * 1e6
	if math.Abs(f) > float64(msWatershed) {
		micro = frac * 1e3
	}
	return fromTimestamp(satI64(math.Floor(f)), int(satU32(math.Round(micro))))
}

// fromTimestampCalc：Date::from_timestamp_calc——时间戳（秒）→ 年月日，外加当天过了多少秒。
func fromTimestampCalc(sec int64) (sdDate, int, sdErr) {
	if sec < unix0000 {
		return sdDate{}, 0, sdTooSmall
	}
	if sec > unix9999 {
		return sdDate{}, 0, sdTooLarge
	}
	diff := sec - unix0000
	deltaDays := diff / 86400
	deltaYears := deltaDays / 365
	leaps := interveningLeapYears(deltaYears)
	ordinal := deltaDays%365 - leaps + 1
	year := deltaYears
	leap := isLeapYear(year)
	for ordinal < 1 {
		year--
		leap = isLeapYear(year)
		if leap {
			ordinal += 366
		} else {
			ordinal += 365
		}
	}
	month, day := monthDay(int(ordinal), leap)
	return sdDate{year: int(year), month: month, day: day}, int((sec%86400 + 86400) % 86400), sdOK // rem_euclid
}

// interveningLeapYears：0000 年到 deltaYears 年之前有几个闰年。
func interveningLeapYears(deltaYears int64) int64 {
	if deltaYears == 0 {
		return 0
	}
	return (deltaYears-1)/4 - (deltaYears-1)/100 + (deltaYears-1)/400 + 1
}

// isLeapYear：speedate 的写法（按 100、400 先判）。
func isLeapYear(y int64) bool {
	if y%100 == 0 {
		return y%400 == 0
	}
	return y%4 == 0
}

// 年中第几天落在哪个区间就是哪个月，日要减去的数是 cut。
var commonYear = [...]struct{ from, to, month, cut int }{
	{1, 31, 1, 0}, {32, 59, 2, 31}, {60, 90, 3, 59}, {91, 120, 4, 90}, {121, 151, 5, 120}, {152, 181, 6, 151},
	{182, 212, 7, 181}, {213, 243, 8, 212}, {244, 273, 9, 243}, {274, 304, 10, 273}, {305, 334, 11, 304},
}
var leapYear = [...]struct{ from, to, month, cut int }{
	{1, 31, 1, 0}, {32, 60, 2, 31}, {61, 91, 3, 60}, {92, 121, 4, 91}, {122, 152, 5, 121}, {153, 182, 6, 152},
	{183, 213, 7, 182}, {214, 244, 8, 213}, {245, 274, 9, 244}, {275, 305, 10, 274}, {306, 335, 11, 305},
}

// monthDay：年中第几天（从 1 起）→ 月、日；最后一段是十二月。
func monthDay(ordinal int, leap bool) (int, int) {
	if leap {
		for _, m := range leapYear {
			if m.from <= ordinal && ordinal <= m.to {
				return m.month, ordinal - m.cut
			}
		}
		return 12, ordinal - 335
	}
	for _, m := range commonYear {
		if m.from <= ordinal && ordinal <= m.to {
			return m.month, ordinal - m.cut
		}
	}
	return 12, ordinal - 334
}

// satI64 / satU32：Rust 浮点转整数的饱和转换（NaN 给 0）。
func satI64(f float64) int64 {
	switch {
	case math.IsNaN(f):
		return 0
	case f >= 9223372036854775808.0:
		return math.MaxInt64
	case f <= -9223372036854775808.0:
		return math.MinInt64
	}
	return int64(f)
}

func satU32(f float64) uint32 {
	switch {
	case math.IsNaN(f) || f <= 0:
		return 0
	case f >= 4294967296.0:
		return math.MaxUint32
	}
	return uint32(f)
}

// ── speedate：字符串 → 日期时间 ──────────────────────────────────────────────

// parseDateTimeBytes：DateTime::parse_bytes_with_config——先按 ISO 8601 解析；不行再按数字解析
// （整数或带小数点的数），得到时间戳；都不行返回 ISO 8601 那一步的错误。
func parseDateTimeBytes(b string) (sdDT, sdErr) {
	d, e := parseRFC3339(b)
	if e == sdOK {
		return d, sdOK
	}
	if n, _, ok := sdIntParse(b); ok {
		return fromTimestamp(n, 0)
	}
	if f, ok := sdFloatParse(b); ok {
		// 绝对值超过 2*10^10 的按毫秒算；秒向下取整，小数部分四舍五入到微秒
		norm := f
		if math.Abs(f) > float64(msWatershed) {
			norm = f / 1000
		}
		sec := satI64(math.Floor(norm))
		micro := satU32(math.Round((norm - float64(sec)) * 1e6))
		return fromTimestamp(sec, int(micro))
	}
	return sdDT{}, e
}

// parseRFC3339：DateTime::parse_bytes_rfc3339_with_config——YYYY-MM-DD、分隔符（T / t / 空格 / 下划线）、时间、时区。
func parseRFC3339(b string) (sdDT, sdErr) {
	date, e := parseDatePartial(b)
	if e != sdOK {
		return sdDT{}, e
	}
	// 第 11 个字节不存在（恰好是一个日期）时 speedate 那边拿到的是 None，同样算分隔符不对
	switch at(b, 10) {
	case 'T', 't', ' ', '_':
	default:
		return sdDT{}, sdBadDateTimeSep
	}
	return parseTimeOffset(b, 11, date)
}

// parseDatePartial：Date::parse_bytes_partial——只看前 10 个字节的年月日，不管后面还有什么。
func parseDatePartial(b string) (sdDate, sdErr) {
	if len(b) < 10 {
		return sdDate{}, sdTooShort
	}
	if !digits(b, 0, 4) {
		return sdDate{}, sdBadYear
	}
	year := int(b[0]-'0')*1000 + int(b[1]-'0')*100 + int(b[2]-'0')*10 + int(b[3]-'0')
	if b[4] != '-' {
		return sdDate{}, sdBadDateSep
	}
	if !digits(b, 5, 2) {
		return sdDate{}, sdBadMonth
	}
	month := int(b[5]-'0')*10 + int(b[6]-'0')
	if b[7] != '-' {
		return sdDate{}, sdBadDateSep
	}
	if !digits(b, 8, 2) {
		return sdDate{}, sdBadDay
	}
	day := int(b[8]-'0')*10 + int(b[9]-'0')
	maxDays := 0
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		maxDays = 31
	case 4, 6, 9, 11:
		maxDays = 30
	case 2:
		if isLeapYear(int64(year)) {
			maxDays = 29
		} else {
			maxDays = 28
		}
	default:
		return sdDate{}, sdBadMonthRange
	}
	if day < 1 || day > maxDays {
		return sdDate{}, sdBadDayRange
	}
	return sdDate{year: year, month: month, day: day}, sdOK
}

// parseTimeOffset：Time::parse_bytes_offset——从 off 起是 HH:MM[:SS[.小数]]，后面可以跟时区；末尾多出字符算错。
func parseTimeOffset(b string, off int, date sdDate) (sdDT, sdErr) {
	if len(b)-off < 5 || !digits(b, off, 2) || b[off+2] != ':' || !digits(b, off+3, 2) {
		return sdDT{}, sdBadTime
	}
	hour := int(b[off]-'0')*10 + int(b[off+1]-'0')
	minute := int(b[off+3]-'0')*10 + int(b[off+4]-'0')
	if hour > 23 || minute > 59 {
		return sdDT{}, sdBadTime
	}
	second, micro, pos := 0, 0, off+5
	if pos < len(b) && b[pos] == ':' {
		if !digits(b, pos+1, 2) {
			return sdDT{}, sdBadTime
		}
		second = int(b[pos+1]-'0')*10 + int(b[pos+2]-'0')
		if second > 59 {
			return sdDT{}, sdBadTime
		}
		pos += 3
		if pos < len(b) && (b[pos] == '.' || b[pos] == ',') {
			pos++
			// 前 6 位进微秒，再往后的丢掉；不足 6 位的末尾补零
			n := 0
			for pos+n < len(b) && b[pos+n] >= '0' && b[pos+n] <= '9' {
				if n < 6 {
					micro = micro*10 + int(b[pos+n]-'0')
				}
				n++
			}
			if n == 0 {
				return sdDT{}, sdBadTime
			}
			for i := n; i < 6; i++ {
				micro *= 10
			}
			pos += n
		}
	}
	var tz *int
	if pos < len(b) {
		next := b[pos]
		pos++
		if next == 'Z' || next == 'z' {
			zero := 0
			tz = &zero
		} else {
			sign := 0
			switch next {
			case '+':
				sign = 1
			case '-':
				sign = -1
			case 0xe2: // U+2212 MINUS（E2 88 92）
				if pos+1 >= len(b) || b[pos] != 0x88 || b[pos+1] != 0x92 {
					return sdDT{}, sdBadTime
				}
				pos += 2
				sign = -1
			default:
				return sdDT{}, sdBadTime
			}
			if !digits(b, pos, 2) {
				return sdDT{}, sdBadTime
			}
			tzHour := int(b[pos]-'0')*10 + int(b[pos+1]-'0')
			// 分钟：冒号后的两位，或者紧跟的一位加两位
			var tzMinute1 int
			switch c := at(b, pos+2); {
			case c == ':':
				pos += 3
				if !digits(b, pos, 1) {
					return sdDT{}, sdBadTime
				}
				tzMinute1 = int(b[pos] - '0')
			case '0' <= c && c <= '9':
				pos += 2
				tzMinute1 = int(c - '0')
			default:
				return sdDT{}, sdBadTime
			}
			if !digits(b, pos+1, 1) {
				return sdDT{}, sdBadTime
			}
			minuteSeconds := tzMinute1*600 + int(b[pos+1]-'0')*60
			if minuteSeconds >= 3600 {
				return sdDT{}, sdBadTime
			}
			offset := sign * (tzHour*3600 + minuteSeconds)
			if offset >= 86400 || offset <= -86400 {
				return sdDT{}, sdBadTime
			}
			tz = &offset
			pos += 2
		}
	}
	if len(b) > pos {
		return sdDT{}, sdExtraCharacters
	}
	return sdDT{year: date.year, month: date.month, day: date.day, hour: hour, minute: minute, second: second,
		micro: micro, tz: tz}, sdOK
}

// parseDateBytes：Date::parse_bytes_with_config——先按 ISO 8601 解析（只许 10 个字节），不行再按整数时间戳解析
// （必须恰好是某天的零点）。
func parseDateBytes(b string) (sdDate, sdErr) {
	date, e := parseDatePartial(b)
	if e == sdOK {
		if len(b) > 10 {
			return sdDate{}, sdExtraCharacters
		}
		return date, sdOK
	}
	if n, _, ok := sdIntParse(b); ok {
		seconds, micro, e := watershed(n)
		if e != sdOK {
			return sdDate{}, e
		}
		d, rest, e := fromTimestampCalc(seconds)
		if e != sdOK {
			return sdDate{}, e
		}
		if rest != 0 || micro != 0 {
			return sdDate{}, sdNotExact
		}
		return d, sdOK
	}
	return sdDate{}, e
}

// sdIntParse：speedate 的 int_parse_bytes——可选的正负号加 ASCII 数字；数值按绝对值累加、每一步都查溢出
// （9223372036854775808 解析不了，不会被回绕成别的数），带负号时多收一个 i64 的最小值。解析不了时返回碰到的
// 那一个字节。
func sdIntParse(b string) (int64, byte, bool) {
	neg := false
	if len(b) >= 2 && (b[0] == '-' || b[0] == '+') {
		neg = b[0] == '-'
		b = b[1:]
	}
	if len(b) == 0 {
		return 0, 0, false
	}
	limit := uint64(math.MaxInt64)
	if neg {
		limit = 1 << 63
	}
	var n uint64
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, c, false
		}
		d := uint64(c - '0')
		if n > (limit-d)/10 {
			return 0, c, false
		}
		n = n*10 + d
	}
	if neg {
		if n == 1<<63 {
			return math.MinInt64, 0, true
		}
		return -int64(n), 0, true
	}
	return int64(n), 0, true
}

// sdFloatParse：speedate 的 float_parse_bytes——整数解析在小数点上失败的才按浮点解析（整数那一路已经试过）。
func sdFloatParse(b string) (float64, bool) {
	if _, bad, ok := sdIntParse(b); ok || bad != '.' {
		return 0, false
	}
	if !lexFloating(b) {
		return 0, false
	}
	f, err := strconv.ParseFloat(b, 64) // 溢出算解析不了
	if err != nil {
		return 0, false
	}
	return f, true
}

// lexFloating：lexical 的 STANDARD 格式——可选的正负号、数字与小数点（两边至少一边有数字）、可选的指数。
// Go 的 ParseFloat 还接受下划线、十六进制、inf、nan，所以先用这个把写法卡住。
func lexFloating(b string) bool {
	i := 0
	if i < len(b) && (b[i] == '+' || b[i] == '-') {
		i++
	}
	num := 0
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
		num++
	}
	if i < len(b) && b[i] == '.' {
		i++
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
			num++
		}
	}
	if num == 0 {
		return false
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		exp := 0
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			i++
			exp++
		}
		if exp == 0 {
			return false
		}
	}
	return i == len(b)
}

func digits(b string, off, n int) bool {
	if off+n > len(b) {
		return false
	}
	for i := off; i < off+n; i++ {
		if b[i] < '0' || b[i] > '9' {
			return false
		}
	}
	return true
}

// at：第 i 个字节，越界给 0。
func at(b string, i int) byte {
	if i >= len(b) {
		return 0
	}
	return b[i]
}
