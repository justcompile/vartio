package engine

import (
	"strings"
	"testing"
)

func TestNationalIDBirthDates(t *testing.T) {
	for _, c := range []struct {
		id   string
		want bool
	}{
		{"198112189876", true},
		{"811218-9876", true},
		{"198507751231", true},  // Coordination number: day + 60
		{"201501011231", true},  // A child
		{"207101011232", false}, // Not born yet
		{"190501011233", false}, // Over 120
		{"198502301230", false}, // 30 February

		{"15078512323", true},
		{"55078512317", true},  // D-number: day + 40
		{"15071560187", true},  // Born 2015
		{"15074591024", true},  // Born 1945, in the 900 series
		{"15073560052", false}, // Not born yet
		{"15078550020", false}, // Born 1885
		{"15078580019", false}, // Never issued
		{"30028512410", false}, // 30 February
	} {
		valid := isValidSwedishPersonnummer
		if len(c.id) == 11 && !strings.Contains(c.id, "-") {
			valid = isValidNorwegianFodselsnummer
		}
		if got := valid([]byte(c.id)); got != c.want {
			t.Errorf("%s: valid=%v, want %v", c.id, got, c.want)
		}
	}
}

// All these numbers are valid IDs, so only what's around them can rule them out.
func TestNationalIDsInText(t *testing.T) {
	for _, c := range []struct {
		text string
		id   string // "" when nothing may be masked
	}{
		{"customer 198112189876 signed in", "198112189876"},
		{"GET /users/198112189876 200", "198112189876"},
		{"GET /api/customers/15078512323/loans", "15078512323"},
		{"pnr=811218-9876&x=1", "811218-9876"},
		{"born 811218-9876.", "811218-9876"},
		{"q=ola+15078512323", "15078512323"},
		{"scan 15078512323-2026.pdf", "15078512323"},
		{"scan_ 198112189876.pdf", "198112189876"},
		{"account=15078512323", "15078512323"},
		{"15078512323 but no more", "15078512323"},

		{"wrote (15078512323 bytes, 1 file)", ""},
		{"wrote 15078512323B", ""},
		{"took 198112189876 ns", ""},
		{"st_free=15078512323, st_used=1", ""},
		{`{"heap_size": "198112189876"}`, ""},
		{"https://shop.example/itm/198112189876", ""},
		{"https://shop.example/items/15078512323-1234-diary", ""},
		{"https://news.example/some-story-198112189876.html", ""},
		{"ratio 1234567.15078512323", ""},
		{"ratio 15078512323.25", ""},
		{"call +15078512323", ""},
		{"ref=811218-9876-9", ""},
		{"ref=12-811218-9876", ""},
	} {
		want := c.text
		if c.id != "" {
			label := "[REDACTED_NO_FNR]"
			if c.id != "15078512323" {
				label = "[REDACTED_SE_PNR]"
			}
			want = strings.Replace(c.text, c.id, label, 1)
		}
		if got, _, _ := ScrubText(c.text, redactAll); got != want {
			t.Errorf("proxy: %q became %q, want %q", c.text, got, want)
		}
		if got := len(AuditLogEvent(map[string]any{"message": c.text}).PIICounts); (got == 1) != (c.id != "") {
			t.Errorf("audit: %q has %d findings", c.text, got)
		}
	}
}

func TestSizeFieldsAreNotIDs(t *testing.T) {
	for _, c := range []struct {
		json string
		want bool
	}{
		{`{"free_bytes":15078512323}`, false},
		{`{"heapSize":"198112189876"}`, false},
		{`{"customer":15078512323}`, true},
		{`{"free_bytes":"customer 15078512323"}`, true},
	} {
		ev, err := DecodeEvent([]byte(c.json))
		if err != nil {
			t.Fatal(err)
		}
		if got := len(AuditLogEvent(ev).PIICounts) > 0; got != c.want {
			t.Errorf("audit of %s found an ID: %v, want %v", c.json, got, c.want)
		}
		for k, v := range ev {
			if got := IsSafeField(k, ValueText(v)); got == c.want {
				t.Errorf("IsSafeField(%s) = %v", c.json, got)
			}
		}
	}
}
