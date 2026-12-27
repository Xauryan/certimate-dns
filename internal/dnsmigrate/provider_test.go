package dnsmigrate

import "testing"

func TestDynadotUsesZoneNameAndReselectsRecords(t *testing.T) {
	z := Zone{Name: "example.test", ProviderID: "legacy-identifier"}
	id, err := zoneIdentity("dynadot", z)
	if nativeProvider("dynadot") != "dynadot" || err != nil || id != z.Name || hasStableRecordID("dynadot") {
		t.Fatal("Dynadot import must not reuse a synthetic DNSMgr record ID")
	}
}
