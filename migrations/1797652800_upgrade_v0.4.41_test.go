package migrations

import (
	"maps"
	"testing"

	"github.com/pocketbase/pocketbase/core"
)

func TestAccessUpgradeOnExistingFork(t *testing.T) {
	app := core.NewBaseApp(core.BaseAppConfig{DataDir: t.TempDir()})
	if err := app.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	defer app.ResetBootstrapState()

	// The fork already has migrations dated later than this upstream addition.
	all := core.AppMigrations
	defer func() { core.AppMigrations = all }()
	var previous core.MigrationsList
	for _, m := range all.Items() {
		if m.File != "1797652800_upgrade_v0.4.41.go" {
			previous.Add(m)
		}
	}
	core.AppMigrations = previous
	if err := app.RunAppMigrations(); err != nil {
		t.Fatal(err)
	}
	c, err := app.FindCollectionByNameOrId("access")
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[string]map[string]string)
	for _, tc := range []struct {
		provider string
		fields   map[string]string
		add      map[string]string
	}{
		{"ssh", map[string]string{"host": "test.example"}, map[string]string{"hostKeyCheckPolicy": "none"}},
		{"ssh", map[string]string{"hostKeyCheckPolicy": "strict", "hostKey": "existing"}, nil},
		{"godaddy", map[string]string{"apiKey": "existing"}, map[string]string{"authMethod": "apikey"}},
		{"godaddy", map[string]string{"authMethod": "pat", "personalAccessToken": "existing"}, nil},
		{"dynadot", map[string]string{"apiKey": "existing"}, nil},
		{"ssh", map[string]string{}, map[string]string{"hostKeyCheckPolicy": "none"}},
	} {
		r := core.NewRecord(c)
		r.Set("name", "test")
		r.Set("provider", tc.provider)
		r.Set("config", tc.fields)
		if err := app.Save(r); err != nil {
			t.Fatal(err)
		}
		want[r.Id] = maps.Clone(tc.fields)
		maps.Copy(want[r.Id], tc.add)
	}
	core.AppMigrations = all
	for range 2 {
		if err := app.RunAppMigrations(); err != nil {
			t.Fatal(err)
		}
		for id, expected := range want {
			r, err := app.FindRecordById(c, id)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]string
			if err := r.UnmarshalJSONField("config", &got); err != nil || !maps.Equal(got, expected) {
				t.Fatalf("unexpected upgraded %s configuration: %v, got %v want %v", r.GetString("provider"), err, got, expected)
			}
		}
	}
}
