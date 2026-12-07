package i18n

import (
	"strings"
	"testing"
)

func TestCatalogKeyParityAndNonEmpty(t *testing.T) {
	base := catalogs[EnUS]
	if len(base) == 0 {
		t.Fatalf("en-US catalog is empty")
	}
	for _, info := range Supported() {
		loc := Locale(info.Code)
		cat, ok := catalogs[loc]
		if !ok {
			t.Fatalf("missing catalog for %s", loc)
		}
		if len(cat) != len(base) {
			t.Errorf("catalog %s has %d keys, want %d", loc, len(cat), len(base))
		}
		for k := range base {
			v, exists := cat[k]
			if !exists {
				t.Errorf("catalog %s missing key %q", loc, k)
			} else if strings.TrimSpace(v) == "" {
				t.Errorf("catalog %s has empty translation for %q", loc, k)
			}
		}
		for k := range cat {
			if _, exists := base[k]; !exists {
				t.Errorf("catalog %s has extra unknown key %q", loc, k)
			}
		}
	}
}

func TestNormalizeAndAcceptLanguage(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"auto", "auto", true},
		{"", "auto", true},
		{"zh_CN.UTF-8", "zh-CN", true},
		{"zh-Hans", "zh-CN", true},
		{"zh-HK", "zh-TW", true},
		{"zh-Hant-TW", "zh-TW", true},
		{"ja", "ja-JP", true},
		{"en_GB", "en-US", true},
		{"xx-INVALID", "", false},
	}
	for _, tc := range cases {
		got, ok := NormalizeConfigTag(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeConfigTag(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	if loc, ok := ParseAcceptLanguage("fr-FR, zh-TW;q=0.9, en-US;q=0.8"); !ok || loc != ZhTW {
		t.Fatalf("expected zh-TW from Accept-Language, got (%s, %v)", loc, ok)
	}
	if loc, ok := ParseAcceptLanguage("en-US;q=0.4, ja-JP;q=0.95"); !ok || loc != JaJP {
		t.Fatalf("expected ja-JP from Accept-Language, got (%s, %v)", loc, ok)
	}
	// CORE-L7: NaN, Inf, negative, and >1 quality factors must be rejected.
	for _, hdr := range []string{"ja-JP;q=NaN", "zh-CN;q=Inf", "zh-TW;q=-Inf", "ja-JP;q=1.5", "zh-CN;q=-0.2"} {
		if loc, ok := ParseAcceptLanguage(hdr); ok {
			t.Fatalf("CORE-L7: expected invalid Accept-Language %q to be rejected, got (%s, true)", hdr, loc)
		}
	}
	if loc, ok := ParseAcceptLanguage("ja-JP;q=NaN, zh-TW;q=0.7"); !ok || loc != ZhTW {
		t.Fatalf("CORE-L7: expected valid fallback zh-TW when higher entry has q=NaN, got (%s, %v)", loc, ok)
	}

	// Verify positional formatting works cleanly across every locale without fmt errors.
	for _, info := range Supported() {
		loc := Locale(info.Code)
		s := T(loc, "doctor.ipupdate.ok", true, 3, 3600, 1200, int64(9))
		if strings.Contains(s, "%!") {
			t.Fatalf("format error in %s: %s", loc, s)
		}
	}
}
