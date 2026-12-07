package model

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Snapshot inputs are immutable evidence. Every test writes a private temporary copy.
// This is opt-in because production snapshots contain private application data.
func TestUpstreamNamespaceLogMigrationSnapshots(t *testing.T) {
	dir := os.Getenv("NGINX_UI_MIGRATION_SNAPSHOTS")
	if dir == "" {
		t.Skip("set NGINX_UI_MIGRATION_SNAPSHOTS to private read-only snapshot directory")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.sqlite"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	for _, source := range paths {
		t.Run(filepath.Base(source), func(t *testing.T) {
			payload, err := os.ReadFile(source)
			require.NoError(t, err)
			originalHash := sha256.Sum256(payload)
			target := filepath.Join(t.TempDir(), "rehearsal.sqlite")
			require.NoError(t, os.WriteFile(target, payload, 0600))
			open := func() *gorm.DB {
				database, err := gorm.Open(sqlite.Open(target), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
				require.NoError(t, err)
				return database
			}
			database := open()
			sqlDB, err := database.DB()
			require.NoError(t, err)
			// Hash only legacy columns; neither record values nor hashes are logged.
			legacyColumns := "id,created_at,updated_at,deleted_at,name,sync_node_ids,order_id,post_sync_action,upstream_test_type,deploy_mode,sync_strategy,sync_interval_minutes"
			digest := func(db *gorm.DB) [32]byte {
				var rows []map[string]interface{}
				require.NoError(t, db.Raw("SELECT "+legacyColumns+" FROM namespaces ORDER BY id").Scan(&rows).Error)
				encoded, err := json.Marshal(rows)
				require.NoError(t, err)
				return sha256.Sum256(encoded)
			}
			certState := func(db *gorm.DB) [32]byte {
				var rows []map[string]interface{}
				require.NoError(t, db.Raw("SELECT id,auto_cert,must_staple FROM certs ORDER BY id").Scan(&rows).Error)
				data, err := json.Marshal(rows)
				require.NoError(t, err)
				return sha256.Sum256(data)
			}
			certBefore := certState(database)
			before := digest(database)
			require.NoError(t, database.AutoMigrate(&Namespace{}, &NginxLogIndex{}, &CertAdvisoryIgnore{}, &CertAdvisoryNotice{}))
			require.NoError(t, database.AutoMigrate(&Namespace{}, &NginxLogIndex{}, &CertAdvisoryIgnore{}, &CertAdvisoryNotice{})) // restart idempotence
			if before != digest(database) {
				t.Fatal("legacy namespace values changed during migration")
			}
			require.True(t, database.Migrator().HasColumn(&Namespace{}, "LegacyMemberNames"))
			require.True(t, database.Migrator().HasColumn(&Namespace{}, "ReplicaSource"))
			var indexSQL string
			require.NoError(t, database.Raw("SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_namespace_replica_source'").Scan(&indexSQL).Error)
			require.Contains(t, strings.ToLower(indexSQL), "unique")
			require.Contains(t, strings.ToLower(indexSQL), "where deleted_at is null")
			tx := database.Begin()
			require.NoError(t, tx.Error)
			// Always roll fixtures back, including failed assertions.
			defer tx.Rollback()
			sourceID := "rehearsal-controller:namespace"
			a := Namespace{Name: "migration-test-a", ReplicaSource: &sourceID}
			require.NoError(t, tx.Create(&a).Error)
			require.Equal(t, PostSyncActionReloadNginx, a.PostSyncAction)
			require.Equal(t, DefaultSyncIntervalMinutes, a.SyncIntervalMinutes)
			duplicate := Namespace{Name: "migration-test-duplicate", ReplicaSource: &sourceID}
			require.Error(t, tx.Create(&duplicate).Error, "active replica identity must remain unique")
			require.NoError(t, tx.Delete(&a).Error)
			replacement := Namespace{Name: "migration-test-replacement", ReplicaSource: &sourceID}
			require.NoError(t, tx.Create(&replacement).Error, "soft-deleted identity must be reusable")
			require.NoError(t, tx.Create(&Namespace{Name: "migration-null-one"}).Error)
			require.NoError(t, tx.Create(&Namespace{Name: "migration-null-two"}).Error)
			idx := NginxLogIndex{Path: "/migration-rehearsal/access.log"}
			require.NoError(t, tx.Create(&idx).Error)
			require.True(t, idx.Enabled)
			require.Equal(t, "not_indexed", idx.IndexStatus)
			require.Zero(t, idx.LastPosition)
			require.Zero(t, idx.DocumentCount)
			require.Error(t, tx.Create(&NginxLogIndex{Path: idx.Path}).Error)
			// New advisory tables must enforce one scope/rule while preserving
			// node-wide ignores during certificate-specific cleanup.
			certID := uint64(900000001)
			rule := "migration-rehearsal"
			ignore := CertAdvisoryIgnore{CertID: certID, RuleID: rule}
			require.NoError(t, tx.Create(&ignore).Error)
			require.Error(t, tx.Create(&CertAdvisoryIgnore{CertID: certID, RuleID: rule}).Error)
			globalIgnore := CertAdvisoryIgnore{CertID: 0, RuleID: rule}
			require.NoError(t, tx.Create(&globalIgnore).Error)
			notice := CertAdvisoryNotice{CertID: certID, RuleID: rule}
			require.NoError(t, tx.Create(&notice).Error)
			require.Nil(t, notice.NotifiedAt)
			require.False(t, notice.Announced())
			require.Error(t, tx.Create(&CertAdvisoryNotice{CertID: certID, RuleID: rule}).Error)
			require.NoError(t, DeleteCertAdvisoryRecords(tx, certID, 0))
			var count int64
			require.NoError(t, tx.Model(&CertAdvisoryIgnore{}).Where("cert_id = ?", certID).Count(&count).Error)
			require.Zero(t, count)
			require.NoError(t, tx.Model(&CertAdvisoryNotice{}).Where("cert_id = ?", certID).Count(&count).Error)
			require.Zero(t, count)
			require.NoError(t, tx.Model(&CertAdvisoryIgnore{}).Where("id = ?", globalIgnore.ID).Count(&count).Error)
			require.EqualValues(t, 1, count)
			require.NoError(t, tx.Rollback().Error)
			if certBefore != certState(database) {
				t.Fatal("certificate pause or must-staple state changed")
			}
			require.NoError(t, sqlDB.Close())
			// Old-schema SELECT after reopening: exercise old reader projection against
			// the expanded file, not just the same connection's schema cache.
			database = open()
			sqlDB, err = database.DB()
			require.NoError(t, err)
			if before != digest(database) {
				t.Fatal("old-schema reader cannot recover identical namespace values")
			}
			var integrity string
			require.NoError(t, database.Raw("PRAGMA integrity_check").Scan(&integrity).Error)
			require.Equal(t, "ok", integrity)
			if certBefore != certState(database) {
				t.Fatal("certificate pause or must-staple state changed")
			}
			require.NoError(t, sqlDB.Close())
			unchanged, err := os.ReadFile(source)
			require.NoError(t, err)
			if originalHash != sha256.Sum256(unchanged) {
				t.Fatal("snapshot evidence was modified")
			}
		})
	}
}
