package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	v1 "github.com/Codfish789/NetworkHelper-Core/pkg/api/v1"
)

//go:embed locales/*.json
var localeFS embed.FS

// Locale represents a canonical BCP-47 locale tag supported by NetworkHelper-Core.
type Locale string

const (
	EnUS Locale = "en-US"
	ZhCN Locale = "zh-CN"
	ZhTW Locale = "zh-TW"
	JaJP Locale = "ja-JP"
)

var supported = []v1.LocaleInfo{
	{Code: string(EnUS), Name: "English (US)", NativeName: "English"},
	{Code: string(ZhCN), Name: "Chinese (Simplified)", NativeName: "简体中文"},
	{Code: string(ZhTW), Name: "Chinese (Traditional)", NativeName: "繁體中文"},
	{Code: string(JaJP), Name: "Japanese", NativeName: "日本語"},
}

var catalogs map[Locale]map[string]string

func init() {
	catalogs = make(map[Locale]map[string]string, len(supported))
	for _, info := range supported {
		raw, err := localeFS.ReadFile("locales/" + info.Code + ".json")
		if err != nil {
			panic(fmt.Sprintf("missing embedded locale catalog %s: %v", info.Code, err))
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			panic(fmt.Sprintf("invalid embedded locale catalog %s: %v", info.Code, err))
		}
		catalogs[Locale(info.Code)] = m
	}
}

// Supported returns metadata for all locales supported by NetworkHelper-Core.
func Supported() []v1.LocaleInfo {
	cp := make([]v1.LocaleInfo, len(supported))
	copy(cp, supported)
	return cp
}

// NormalizeConfigTag normalizes a user-configured language tag into "auto" or a canonical supported code.
// Returns (normalized, ok).
func NormalizeConfigTag(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "auto") {
		return "auto", true
	}
	if loc, ok := matchTag(s); ok {
		return string(loc), true
	}
	return "", false
}

// Match parses a single locale string (e.g. "zh_CN.UTF-8", "zh-Hant", "ja") into a supported Locale.
func Match(raw string) (Locale, bool) {
	return matchTag(raw)
}

func matchTag(raw string) (Locale, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	// Strip encoding / modifier suffixes like ".UTF-8" or "@euro".
	if idx := strings.IndexAny(s, ".@"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ToLower(strings.ReplaceAll(s, "_", "-"))
	switch s {
	case "en", "en-us", "en-gb", "en-au", "en-ca", "c", "posix":
		return EnUS, true
	case "zh", "zh-cn", "zh-sg", "zh-hans", "zh-hans-cn", "zh-hans-sg":
		return ZhCN, true
	case "zh-tw", "zh-hk", "zh-mo", "zh-hant", "zh-hant-tw", "zh-hant-hk", "zh-hant-mo":
		return ZhTW, true
	case "ja", "ja-jp":
		return JaJP, true
	}
	switch {
	case strings.HasPrefix(s, "zh-hant"), strings.HasPrefix(s, "zh-tw"), strings.HasPrefix(s, "zh-hk"), strings.HasPrefix(s, "zh-mo"):
		return ZhTW, true
	case strings.HasPrefix(s, "zh"):
		return ZhCN, true
	case strings.HasPrefix(s, "ja"):
		return JaJP, true
	case strings.HasPrefix(s, "en"):
		return EnUS, true
	default:
		return "", false
	}
}

// ParseAcceptLanguage resolves the highest-priority supported locale from an HTTP Accept-Language header.
func ParseAcceptLanguage(header string) (Locale, bool) {
	type weighted struct {
		loc Locale
		q   float64
		idx int
	}
	var cands []weighted
	parts := strings.Split(header, ",")
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		segs := strings.Split(part, ";")
		tag := strings.TrimSpace(segs[0])
		q := 1.0
		invalidQ := false
		for _, param := range segs[1:] {
			param = strings.TrimSpace(param)
			if strings.HasPrefix(strings.ToLower(param), "q=") {
				v, err := strconv.ParseFloat(strings.TrimSpace(param[2:]), 64)
				if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
					invalidQ = true
					break
				}
				q = v
			}
		}
		if invalidQ || q <= 0 {
			continue
		}
		if loc, ok := matchTag(tag); ok {
			cands = append(cands, weighted{loc: loc, q: q, idx: i})
		}
	}
	if len(cands) == 0 {
		return "", false
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].q != cands[j].q {
			return cands[i].q > cands[j].q
		}
		return cands[i].idx < cands[j].idx
	})
	return cands[0].loc, true
}

// DetectSystem detects the host environment locale from standard environment variables.
func DetectSystem() Locale {
	for _, key := range []string{"NETWORKHELPER_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if val := strings.TrimSpace(os.Getenv(key)); val != "" {
			if loc, ok := matchTag(val); ok {
				return loc
			}
		}
	}
	return EnUS
}

// Resolve determines the effective Locale from an explicit override (e.g. query param or Accept-Language),
// falling back to configured language, then system environment, and finally en-US.
func Resolve(configLang, explicitOverride, acceptLanguage string) Locale {
	if explicitOverride != "" && !strings.EqualFold(strings.TrimSpace(explicitOverride), "auto") {
		if loc, ok := matchTag(explicitOverride); ok {
			return loc
		}
	}
	if acceptLanguage != "" {
		if loc, ok := ParseAcceptLanguage(acceptLanguage); ok {
			return loc
		}
	}
	if configLang != "" && !strings.EqualFold(strings.TrimSpace(configLang), "auto") {
		if loc, ok := matchTag(configLang); ok {
			return loc
		}
	}
	return DetectSystem()
}

// T looks up key in loc (falling back to en-US, then key itself) and applies optional fmt.Sprintf args.
func T(loc Locale, key string, args ...any) string {
	tmpl := ""
	if m, ok := catalogs[loc]; ok {
		tmpl = m[key]
	}
	if tmpl == "" {
		if m, ok := catalogs[EnUS]; ok {
			tmpl = m[key]
		}
	}
	if tmpl == "" {
		return key
	}
	if len(args) == 0 {
		return tmpl
	}
	return fmt.Sprintf(tmpl, args...)
}
