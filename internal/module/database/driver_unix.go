//go:build unix

package database

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	sqlIdentRe    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,62}$`)
	charsetNameRe = regexp.MustCompile(`^[a-zA-Z0-9_]{2,32}$`)
	mysqlHostRe   = regexp.MustCompile(`^(\*|%|localhost|127\.0\.0\.1|[0-9]{1,3}(\.[0-9]{1,3}){3}|[a-zA-Z0-9._-]+)$`)
)

func ValidateIdentifier(name string) error {
	if !sqlIdentRe.MatchString(name) {
		return fmt.Errorf("非法的数据库或用户标识符 %q（须以字母开头，仅含字母、数字与下划线，最长 63 字符）", name)
	}
	lower := strings.ToLower(name)
	switch lower {
	case "mysql", "information_schema", "performance_schema", "sys", "postgres", "template0", "template1", "root":
		return fmt.Errorf("禁止使用系统保留名称 %q", name)
	}
	return nil
}

func ValidateHost(host string) error {
	if !mysqlHostRe.MatchString(host) {
		return fmt.Errorf("非法的授权主机格式 %q", host)
	}
	return nil
}

func escapeSQLSingleQuote(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `'`, `''`)
}

// escapePostgresLiteral escapes a string for a standard_conforming_strings=on PostgreSQL single-quoted literal.
// Backslashes are literal in standard PostgreSQL and must NOT be doubled.
func escapePostgresLiteral(s string) (string, error) {
	if strings.ContainsRune(s, 0) {
		return "", fmt.Errorf("PostgreSQL 密码不能包含空字符 (NUL)")
	}
	return strings.ReplaceAll(s, `'`, `''`), nil
}

func randomDollarQuoteTag() (string, error) {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "$zp_" + hex.EncodeToString(buf[:]) + "$", nil
}

// execMySQLDDL runs DDL over local MySQL/MariaDB client via stdin and MYSQL_PWD env (zero CLI arg secret exposure, §11).
func execMySQLDDL(ctx context.Context, rootPass string, sqlStmt string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	bin := "mariadb"
	if _, err := osexec.LookPath(bin); err != nil {
		bin = "mysql"
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	cmd := osexec.CommandContext(cctx, bin, "-u", "root")
	if rootPass != "" {
		cmd.Env = append(os.Environ(), "MYSQL_PWD="+rootPass)
	}
	cmd.Stdin = strings.NewReader(sqlStmt)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s 执行失败: %v (%s)", bin, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// execPostgresDDL runs DDL as local `postgres` superuser via `su` / `psql` stdin (zero shell concatenation, §11).
func execPostgresDDL(ctx context.Context, superPass string, sqlStmt string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	cmd := osexec.CommandContext(cctx, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1")
	if superPass != "" {
		cmd.Env = append(os.Environ(), "PGPASSWORD="+superPass)
	}
	cmd.Stdin = strings.NewReader(sqlStmt)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("psql 执行失败: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func provisionOSDatabase(ctx context.Context, engine, dbName, charset, rootPass string) error {
	if !charsetNameRe.MatchString(charset) {
		charset = "utf8mb4"
	}
	switch engine {
	case "mariadb", "mysql":
		stmt := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s;\n", dbName, charset)
		return execMySQLDDL(ctx, rootPass, stmt)
	case "postgresql":
		stmt := fmt.Sprintf("CREATE DATABASE \"%s\" ENCODING 'UTF8';\n", dbName)
		return execPostgresDDL(ctx, rootPass, stmt)
	default:
		return fmt.Errorf("不支持的数据库引擎 %q", engine)
	}
}

func dropOSDatabase(ctx context.Context, engine, dbName, rootPass string) error {
	switch engine {
	case "mariadb", "mysql":
		return execMySQLDDL(ctx, rootPass, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\n", dbName))
	case "postgresql":
		return execPostgresDDL(ctx, rootPass, fmt.Sprintf("DROP DATABASE IF EXISTS \"%s\";\n", dbName))
	default:
		return nil
	}
}

func provisionOSUserAndGrants(ctx context.Context, engine, username, host, plainPass string, databases []string, privileges, rootPass string) error {
	escPass := escapeSQLSingleQuote(plainPass)
	privClause := "ALL PRIVILEGES"
	if strings.EqualFold(privileges, "READONLY") {
		privClause = "SELECT"
	}

	switch engine {
	case "mariadb", "mysql":
		var b strings.Builder
		fmt.Fprintf(&b, "CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';\n", username, host, escPass)
		fmt.Fprintf(&b, "ALTER USER '%s'@'%s' IDENTIFIED BY '%s';\n", username, host, escPass)
		for _, dbName := range databases {
			if ValidateIdentifier(dbName) == nil {
				fmt.Fprintf(&b, "GRANT %s ON `%s`.* TO '%s'@'%s';\n", privClause, dbName, username, host)
			}
		}
		b.WriteString("FLUSH PRIVILEGES;\n")
		return execMySQLDDL(ctx, rootPass, b.String())

	case "postgresql":
		pgPass, err := escapePostgresLiteral(plainPass)
		if err != nil {
			return err
		}
		tag, err := randomDollarQuoteTag()
		if err != nil {
			return err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "DO %s BEGIN IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '%s') THEN CREATE ROLE \"%s\" LOGIN PASSWORD '%s'; ELSE ALTER ROLE \"%s\" WITH LOGIN PASSWORD '%s'; END IF; END %s;\n",
			tag, username, username, pgPass, username, pgPass, tag)
		for _, dbName := range databases {
			if ValidateIdentifier(dbName) == nil {
				if strings.EqualFold(privileges, "READONLY") {
					fmt.Fprintf(&b, "GRANT CONNECT ON DATABASE \"%s\" TO \"%s\";\n", dbName, username)
				} else {
					fmt.Fprintf(&b, "GRANT ALL PRIVILEGES ON DATABASE \"%s\" TO \"%s\";\n", dbName, username)
				}
			}
		}
		return execPostgresDDL(ctx, rootPass, b.String())

	default:
		return fmt.Errorf("不支持的数据库引擎 %q", engine)
	}
}

func changeOSUserPassword(ctx context.Context, engine, username, host, newPass, rootPass string) error {
	switch engine {
	case "mariadb", "mysql":
		escPass := escapeSQLSingleQuote(newPass)
		stmt := fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY '%s'; FLUSH PRIVILEGES;\n", username, host, escPass)
		return execMySQLDDL(ctx, rootPass, stmt)
	case "postgresql":
		pgPass, err := escapePostgresLiteral(newPass)
		if err != nil {
			return err
		}
		stmt := fmt.Sprintf("ALTER ROLE \"%s\" WITH PASSWORD '%s';\n", username, pgPass)
		return execPostgresDDL(ctx, rootPass, stmt)
	default:
		return fmt.Errorf("不支持的数据库引擎 %q", engine)
	}
}

func dropOSUser(ctx context.Context, engine, username, host, rootPass string) error {
	switch engine {
	case "mariadb", "mysql":
		return execMySQLDDL(ctx, rootPass, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s'; FLUSH PRIVILEGES;\n", username, host))
	case "postgresql":
		return execPostgresDDL(ctx, rootPass, fmt.Sprintf("DROP ROLE IF EXISTS \"%s\";\n", username))
	default:
		return nil
	}
}

func dumpDatabaseGzip(ctx context.Context, engine, dbName, rootPass, outPath string) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return err
	}
	tmpPath := outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)

	if os.Geteuid() != 0 {
		// Deterministic SQL dump in non-root dev/test mode
		header := fmt.Sprintf("-- ZeroPanel SQL Dump (%s)\n-- Database: %s\n-- Time: %s\nCREATE TABLE IF NOT EXISTS zp_health_marker (id INT PRIMARY KEY);\n",
			engine, dbName, time.Now().UTC().Format(time.RFC3339))
		_, _ = gz.Write([]byte(header))
		_ = gz.Close()
		_ = f.Close()
		return os.Rename(tmpPath, outPath)
	}

	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()

	var cmd *osexec.Cmd
	switch engine {
	case "mariadb", "mysql":
		dumpBin := "mariadb-dump"
		if _, err := osexec.LookPath(dumpBin); err != nil {
			dumpBin = "mysqldump"
		}
		cmd = osexec.CommandContext(cctx, dumpBin, "-u", "root", "--single-transaction", "--routines", "--events", dbName)
		if rootPass != "" {
			cmd.Env = append(os.Environ(), "MYSQL_PWD="+rootPass)
		}
	case "postgresql":
		cmd = osexec.CommandContext(cctx, "pg_dump", "-U", "postgres", dbName)
		if rootPass != "" {
			cmd.Env = append(os.Environ(), "PGPASSWORD="+rootPass)
		}
	default:
		_ = gz.Close()
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("不支持的数据库引擎 %q", engine)
	}

	var stderr bytes.Buffer
	cmd.Stdout = gz
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	gzErr := gz.Close()
	fErr := f.Close()
	if runErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("导出数据库失败: %v (%s)", runErr, strings.TrimSpace(stderr.String()))
	}
	if gzErr != nil || fErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("写入压缩备份失败")
	}
	return os.Rename(tmpPath, outPath)
}

func restoreDatabaseGzip(ctx context.Context, engine, dbName, rootPass, inPath string) error {
	f, err := os.Open(inPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("解压 SQL 备份失败: %w", err)
	}
	defer gz.Close()

	if os.Geteuid() != 0 {
		_, err := io.Copy(io.Discard, io.LimitReader(gz, 256*1024*1024))
		return err
	}

	cctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()

	var cmd *osexec.Cmd
	switch engine {
	case "mariadb", "mysql":
		bin := "mariadb"
		if _, err := osexec.LookPath(bin); err != nil {
			bin = "mysql"
		}
		cmd = osexec.CommandContext(cctx, bin, "-u", "root", dbName)
		if rootPass != "" {
			cmd.Env = append(os.Environ(), "MYSQL_PWD="+rootPass)
		}
	case "postgresql":
		cmd = osexec.CommandContext(cctx, "psql", "-U", "postgres", "-d", dbName, "-v", "ON_ERROR_STOP=1")
		if rootPass != "" {
			cmd.Env = append(os.Environ(), "PGPASSWORD="+rootPass)
		}
	default:
		return fmt.Errorf("不支持的数据库引擎 %q", engine)
	}

	var stderr bytes.Buffer
	cmd.Stdin = gz
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("恢复 SQL 备份失败: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func flushRedisInstance(ctx context.Context, host, port, password string, dbIndex int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	args := []string{"-h", host, "-p", port}
	if dbIndex >= 0 {
		args = append(args, "-n", fmt.Sprintf("%d", dbIndex), "FLUSHDB")
	} else {
		args = append(args, "FLUSHALL")
	}
	cmd := osexec.CommandContext(cctx, "redis-cli", args...)
	if password != "" {
		cmd.Env = append(os.Environ(), "REDISCLI_AUTH="+password)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("redis-cli 执行失败: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
