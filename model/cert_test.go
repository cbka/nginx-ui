package model

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/0xJacky/Nginx-UI/internal/testdb"
	"github.com/0xJacky/Nginx-UI/settings"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupCertTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	db, err := gorm.Open(
		sqlite.Open(testdb.DSN(t)),
		&gorm.Config{Logger: logger.Default.LogMode(logger.Silent)},
	)
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&Cert{}))

	previousDB := UseDB()
	Use(db)
	t.Cleanup(func() {
		Use(previousDB)
	})

	return db
}

func setupCertNginxConfDir(t *testing.T) string {
	t.Helper()

	confDir := t.TempDir()
	previous := settings.NginxSettings.ConfigDir
	settings.NginxSettings.ConfigDir = confDir
	t.Cleanup(func() {
		settings.NginxSettings.ConfigDir = previous
	})
	return confDir
}

func TestGetAutoCertListIncludesStandaloneIPAndExcludesDisabledSites(t *testing.T) {
	db := setupCertTestDB(t)
	confDir := setupCertNginxConfDir(t)

	availableDir := filepath.Join(confDir, "sites-available")
	enabledDir := filepath.Join(confDir, "sites-enabled")
	require.NoError(t, os.MkdirAll(availableDir, 0o755))
	require.NoError(t, os.MkdirAll(enabledDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(availableDir, "enabled.conf"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(enabledDir, "enabled.conf"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(availableDir, "disabled.conf"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(availableDir, "maintenance.conf"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(enabledDir, "maintenance.conf"+MaintenanceConfigSuffix), nil, 0o644))

	require.NoError(t, db.Create([]*Cert{
		{
			Name:            "203.0.113.8",
			Filename:        "203.0.113.8",
			Domains:         []string{"203.0.113.8"},
			AutoCert:        AutoCertEnabled,
			ChallengeMethod: CertChallengeMethodHTTP01,
			Profile:         "shortlived",
		},
		{
			Name:            "enabled.conf",
			Filename:        "enabled.conf",
			Domains:         []string{"enabled.example.com"},
			AutoCert:        AutoCertEnabled,
			ChallengeMethod: CertChallengeMethodHTTP01,
		},
		{
			Name:            "disabled.conf",
			Filename:        "disabled.conf",
			Domains:         []string{"disabled.example.com"},
			AutoCert:        AutoCertEnabled,
			ChallengeMethod: CertChallengeMethodHTTP01,
		},
		{
			Name:            "dns-disabled.conf",
			Filename:        "disabled.conf",
			Domains:         []string{"*.example.com"},
			AutoCert:        AutoCertEnabled,
			ChallengeMethod: CertChallengeMethodDNS01,
		},
		{
			Name:            "maintenance.conf",
			Filename:        "maintenance.conf",
			Domains:         []string{"maintenance.example.com"},
			AutoCert:        AutoCertEnabled,
			ChallengeMethod: CertChallengeMethodHTTP01,
		},
		// These files have no source site. Standalone eligibility must never
		// reactivate an explicitly disabled or paused certificate.
		{Name: "disabled-standalone-http", Filename: "disabled-standalone-http", AutoCert: AutoCertDisabled, ChallengeMethod: CertChallengeMethodHTTP01},
		{Name: "disabled-standalone-dns", Filename: "disabled-standalone-dns", AutoCert: AutoCertDisabled, ChallengeMethod: CertChallengeMethodDNS01},
		{Name: "paused-standalone-http", Filename: "paused-standalone-http", AutoCert: AutoCertPaused, ChallengeMethod: CertChallengeMethodHTTP01},
		{Name: "paused-standalone-dns", Filename: "paused-standalone-dns", AutoCert: AutoCertPaused, ChallengeMethod: CertChallengeMethodDNS01},
		{
			Name:            "paused.conf",
			Filename:        "enabled.conf",
			Domains:         []string{"paused.example.com"},
			AutoCert:        AutoCertPaused,
			ChallengeMethod: CertChallengeMethodHTTP01,
		},
	}).Error)

	got := GetAutoCertList()
	names := make([]string, 0, len(got))
	for _, c := range got {
		names = append(names, c.Name)
	}
	require.ElementsMatch(t, []string{"203.0.113.8", "enabled.conf", "dns-disabled.conf", "maintenance.conf"}, names)
}

func TestGetAutoCertListWithoutSitesDirectories(t *testing.T) {
	db := setupCertTestDB(t)
	_ = setupCertNginxConfDir(t)

	require.NoError(t, db.Create(&Cert{
		Name:            "198.51.100.10",
		Filename:        "198.51.100.10",
		Domains:         []string{"198.51.100.10"},
		AutoCert:        AutoCertEnabled,
		ChallengeMethod: CertChallengeMethodHTTP01,
		Profile:         "shortlived",
	}).Error)

	got := GetAutoCertList()
	require.Len(t, got, 1)
	require.Equal(t, "198.51.100.10", got[0].Name)
}

func TestGetAutoCertListDoesNotTreatUnreadableSiteStateAsStandalone(t *testing.T) {
	for _, directory := range []string{"sites-available", "sites-enabled"} {
		t.Run(directory, func(t *testing.T) {
			db := setupCertTestDB(t)
			confDir := setupCertNginxConfDir(t)
			// A regular file in place of the directory reliably causes a read
			// error even when the tests run as root.
			require.NoError(t, os.WriteFile(filepath.Join(confDir, directory), nil, 0o600))
			require.NoError(t, db.Create([]*Cert{
				{Name: "http", Filename: "absent", AutoCert: AutoCertEnabled, ChallengeMethod: CertChallengeMethodHTTP01},
				{Name: "dns", Filename: "absent", AutoCert: AutoCertEnabled, ChallengeMethod: CertChallengeMethodDNS01},
				{Name: "paused", Filename: "absent", AutoCert: AutoCertPaused, ChallengeMethod: CertChallengeMethodDNS01},
			}).Error)
			got := GetAutoCertList()
			require.Len(t, got, 1)
			require.Equal(t, "dns", got[0].Name)
		})
	}
}
