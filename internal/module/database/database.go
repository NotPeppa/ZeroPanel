package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/recipe"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
	"github.com/NotPeppa/ZeroPanel/internal/task"
)

const dbUserSecretPurpose = "db-user-password"

type Module struct {
	plat     system.Platform
	cfg      *config.Config
	store    *store.Store
	sealBox  *security.SealBox
	tasks    *task.Manager
	executor *recipe.Executor
}

func New(plat system.Platform, cfg *config.Config, st *store.Store, sealBox *security.SealBox, tasks *task.Manager, runner *sysExec.Runner) *Module {
	return &Module{
		plat:     plat,
		cfg:      cfg,
		store:    st,
		sealBox:  sealBox,
		tasks:    tasks,
		executor: recipe.NewExecutor(plat, cfg, st, sealBox, runner, recipe.InstallHooks{}),
	}
}

func (m *Module) ID() string                                { return "database" }
func (m *Module) Name() string                              { return "数据库管理" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/databases/engines", m.handleListEngines)
	mux.HandleFunc("GET /api/v1/nodes/{node}/databases", m.handleListDatabases)
	mux.HandleFunc("POST /api/v1/nodes/{node}/databases", m.handleCreateDatabase)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/databases/{id}", m.handleDeleteDatabase)
	mux.HandleFunc("GET /api/v1/nodes/{node}/databases/{id}/backups", m.handleListDBBackups)
	mux.HandleFunc("POST /api/v1/nodes/{node}/databases/{id}/backup", m.handleBackupDatabase)
	mux.HandleFunc("POST /api/v1/nodes/{node}/databases/{id}/restore", m.handleRestoreDatabase)

	mux.HandleFunc("GET /api/v1/nodes/{node}/databases/users", m.handleListUsers)
	mux.HandleFunc("POST /api/v1/nodes/{node}/databases/users", m.handleCreateUser)
	mux.HandleFunc("POST /api/v1/nodes/{node}/databases/users/{id}/password", m.handleChangeUserPassword)
	mux.HandleFunc("POST /api/v1/nodes/{node}/databases/users/{id}/reveal", m.handleRevealUserPassword)
	mux.HandleFunc("DELETE /api/v1/nodes/{node}/databases/users/{id}", m.handleDeleteUser)

	mux.HandleFunc("POST /api/v1/nodes/{node}/redis/flush", m.handleFlushRedis)
}

type EngineOverview struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Version   string            `json:"version"`
	Installed bool              `json:"installed"`
	Running   bool              `json:"running"`
	Bind      string            `json:"bind"`
	Port      string            `json:"port"`
	Params    map[string]string `json:"params"`
}

type SQLBackupItem struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

func (m *Module) handleListEngines(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	defs := []struct {
		id      string
		name    string
		defPort string
	}{
		{"mariadb", "MariaDB", "3306"},
		{"mysql", "MySQL", "3306"},
		{"postgresql", "PostgreSQL", "5432"},
		{"redis", "Redis", "6379"},
	}

	var out []EngineOverview
	for _, d := range defs {
		ev := EngineOverview{
			ID:     d.id,
			Name:   d.name,
			Bind:   "127.0.0.1",
			Port:   d.defPort,
			Params: map[string]string{},
		}
		if appRec, err := m.store.GetApp(ctx, d.id); err == nil {
			ev.Installed = true
			ev.Version = appRec.RecipeVersion
			ev.Params = appRec.Params
			if appRec.Params["bind"] != "" {
				ev.Bind = appRec.Params["bind"]
			}
			if appRec.Params["port"] != "" {
				ev.Port = appRec.Params["port"]
			}
			if os.Geteuid() == 0 && appRec.ServiceName != "" {
				if st, err := m.plat.Service().Status(appRec.ServiceName); err == nil {
					ev.Running = st.Running
				}
			} else {
				ev.Running = true
			}
		}
		out = append(out, ev)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (m *Module) handleListDatabases(w http.ResponseWriter, r *http.Request) {
	eng := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("engine")))
	items, err := m.store.ListDatabases(r.Context(), eng)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if items == nil {
		items = []store.DatabaseRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleCreateDatabase(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Engine     string `json:"engine"` // mariadb | mysql | postgresql
		Name       string `json:"name"`
		Charset    string `json:"charset"`
		Remark     string `json:"remark"`
		CreateUser bool   `json:"create_user"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		Host       string `json:"host"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}

	req.Engine = strings.ToLower(strings.TrimSpace(req.Engine))
	if req.Engine != "mariadb" && req.Engine != "mysql" && req.Engine != "postgresql" {
		writeErr(w, http.StatusBadRequest, "INVALID_ENGINE", "数据库引擎必须为 mariadb、mysql 或 postgresql")
		return
	}
	if _, err := m.store.GetApp(ctx, req.Engine); err != nil {
		writeErr(w, http.StatusBadRequest, "ENGINE_NOT_INSTALLED", fmt.Sprintf("数据库引擎 %s 尚未安装，请先在「应用与数据库 -> 应用安装」中安装", req.Engine))
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	if err := ValidateIdentifier(req.Name); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_DB_NAME", err.Error())
		return
	}
	if req.Charset == "" {
		if req.Engine == "postgresql" {
			req.Charset = "UTF8"
		} else {
			req.Charset = "utf8mb4"
		}
	}

	rootPass := m.engineRootPassword(ctx, req.Engine)
	if err := provisionOSDatabase(ctx, req.Engine, req.Name, req.Charset, rootPass); err != nil {
		writeErr(w, http.StatusBadRequest, "PROVISION_DB_FAILED", err.Error())
		return
	}

	ownerUser := ""
	issuedPlainPass := ""
	if req.CreateUser {
		uname := strings.TrimSpace(req.Username)
		if uname == "" {
			uname = req.Name
		}
		if err := ValidateIdentifier(uname); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_USERNAME", err.Error())
			return
		}
		host := strings.TrimSpace(req.Host)
		if host == "" {
			host = "127.0.0.1"
		}
		if err := ValidateHost(host); err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_HOST", err.Error())
			return
		}
		pw := strings.TrimSpace(req.Password)
		if pw == "" {
			pw, _ = security.GeneratePassword(18)
		}
		if err := provisionOSUserAndGrants(ctx, req.Engine, uname, host, pw, []string{req.Name}, "ALL", rootPass); err != nil {
			writeErr(w, http.StatusBadRequest, "PROVISION_USER_FAILED", err.Error())
			return
		}
		encPW, err := m.sealBox.Encrypt(dbUserSecretPurpose, []byte(pw))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "SEAL_ERROR", err.Error())
			return
		}
		_, err = m.store.CreateDatabaseUser(ctx, &store.DatabaseUserRecord{
			Engine:      req.Engine,
			Username:    uname,
			Host:        host,
			PasswordEnc: encPW,
			Databases:   []string{req.Name},
			Privileges:  "ALL",
		})
		if err != nil {
			writeErr(w, http.StatusConflict, "DB_USER_EXISTS", "数据库用户已存在或创建失败: "+err.Error())
			return
		}
		ownerUser = uname
		issuedPlainPass = pw
	}

	created, err := m.store.CreateDatabase(ctx, &store.DatabaseRecord{
		Engine:    req.Engine,
		Name:      req.Name,
		Charset:   req.Charset,
		OwnerUser: ownerUser,
		Remark:    strings.TrimSpace(req.Remark),
	})
	if err != nil {
		writeErr(w, http.StatusConflict, "DATABASE_EXISTS", "同名数据库已存在")
		return
	}

	m.audit(r, "db.create", req.Engine+":"+req.Name, "success", "owner="+ownerUser)
	writeJSON(w, http.StatusCreated, map[string]any{
		"item":             created,
		"initial_password": issuedPlainPass,
	})
}

func (m *Module) handleDeleteDatabase(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效数据库 ID")
		return
	}
	rec, err := m.store.GetDatabase(ctx, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "DB_NOT_FOUND", "数据库不存在")
		return
	}
	rootPass := m.engineRootPassword(ctx, rec.Engine)
	if err := dropOSDatabase(ctx, rec.Engine, rec.Name, rootPass); err != nil {
		writeErr(w, http.StatusBadRequest, "DROP_DB_FAILED", err.Error())
		return
	}
	_ = m.store.DeleteDatabase(ctx, id)
	m.audit(r, "db.delete", rec.Engine+":"+rec.Name, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) handleListUsers(w http.ResponseWriter, r *http.Request) {
	eng := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("engine")))
	items, err := m.store.ListDatabaseUsers(r.Context(), eng)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	if items == nil {
		items = []store.DatabaseUserRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *Module) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var req struct {
		Engine     string   `json:"engine"`
		Username   string   `json:"username"`
		Password   string   `json:"password"`
		Host       string   `json:"host"`
		Databases  []string `json:"databases"`
		Privileges string   `json:"privileges"` // ALL | READONLY
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	req.Engine = strings.ToLower(strings.TrimSpace(req.Engine))
	if req.Engine != "mariadb" && req.Engine != "mysql" && req.Engine != "postgresql" {
		writeErr(w, http.StatusBadRequest, "INVALID_ENGINE", "不支持的数据库引擎")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if err := ValidateIdentifier(req.Username); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_USERNAME", err.Error())
		return
	}
	if req.Host == "" {
		req.Host = "127.0.0.1"
	}
	if err := ValidateHost(req.Host); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_HOST", err.Error())
		return
	}
	if strings.TrimSpace(req.Password) == "" {
		req.Password, _ = security.GeneratePassword(18)
	}
	if req.Privileges != "READONLY" {
		req.Privileges = "ALL"
	}

	rootPass := m.engineRootPassword(ctx, req.Engine)
	if err := provisionOSUserAndGrants(ctx, req.Engine, req.Username, req.Host, req.Password, req.Databases, req.Privileges, rootPass); err != nil {
		writeErr(w, http.StatusBadRequest, "CREATE_DB_USER_FAILED", err.Error())
		return
	}
	encPW, err := m.sealBox.Encrypt(dbUserSecretPurpose, []byte(req.Password))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "SEAL_ERROR", err.Error())
		return
	}
	created, err := m.store.CreateDatabaseUser(ctx, &store.DatabaseUserRecord{
		Engine:      req.Engine,
		Username:    req.Username,
		Host:        req.Host,
		PasswordEnc: encPW,
		Databases:   req.Databases,
		Privileges:  req.Privileges,
	})
	if err != nil {
		writeErr(w, http.StatusConflict, "DB_USER_EXISTS", "同名数据库账号已存在")
		return
	}
	m.audit(r, "db.user_create", req.Engine+":"+req.Username, "success", "")
	writeJSON(w, http.StatusCreated, map[string]any{"item": created, "password": req.Password})
}

func (m *Module) handleChangeUserPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效账号 ID")
		return
	}
	uRec, err := m.store.GetDatabaseUser(ctx, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "数据库账号不存在")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req)
	pw := strings.TrimSpace(req.Password)
	if pw == "" {
		pw, _ = security.GeneratePassword(18)
	}

	rootPass := m.engineRootPassword(ctx, uRec.Engine)
	if err := changeOSUserPassword(ctx, uRec.Engine, uRec.Username, uRec.Host, pw, rootPass); err != nil {
		writeErr(w, http.StatusBadRequest, "CHANGE_PASSWORD_FAILED", err.Error())
		return
	}
	encPW, err := m.sealBox.Encrypt(dbUserSecretPurpose, []byte(pw))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "SEAL_ERROR", err.Error())
		return
	}
	if err := m.store.UpdateDatabaseUserPassword(ctx, id, encPW); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", err.Error())
		return
	}
	m.audit(r, "db.user_passwd", uRec.Engine+":"+uRec.Username, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"updated": true, "password": pw})
}

func (m *Module) handleRevealUserPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效账号 ID")
		return
	}
	uRec, err := m.store.GetDatabaseUser(ctx, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "数据库账号不存在")
		return
	}
	plain, err := m.sealBox.Decrypt(dbUserSecretPurpose, uRec.PasswordEnc)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DECRYPT_FAILED", err.Error())
		return
	}
	m.audit(r, "db.reveal_password", uRec.Engine+":"+uRec.Username, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"password": string(plain)})
}

func (m *Module) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效账号 ID")
		return
	}
	uRec, err := m.store.GetDatabaseUser(ctx, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "数据库账号不存在")
		return
	}
	rootPass := m.engineRootPassword(ctx, uRec.Engine)
	if err := dropOSUser(ctx, uRec.Engine, uRec.Username, uRec.Host, rootPass); err != nil {
		writeErr(w, http.StatusBadRequest, "DROP_USER_FAILED", err.Error())
		return
	}
	_ = m.store.DeleteDatabaseUser(ctx, id)
	m.audit(r, "db.user_delete", uRec.Engine+":"+uRec.Username, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (m *Module) dbBackupDir(engine, dbName string) string {
	return filepath.Join(m.cfg.Paths.DataDir, "db_backups", engine, dbName)
}

func (m *Module) handleListDBBackups(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效数据库 ID")
		return
	}
	dbRec, err := m.store.GetDatabase(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "DB_NOT_FOUND", "数据库不存在")
		return
	}
	dir := m.dbBackupDir(dbRec.Engine, dbRec.Name)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{"items": []SQLBackupItem{}})
			return
		}
		writeErr(w, http.StatusInternalServerError, "READ_DIR_FAILED", err.Error())
		return
	}
	var out []SQLBackupItem
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".sql.gz") {
			continue
		}
		if info, err := de.Info(); err == nil {
			out = append(out, SQLBackupItem{
				Name:    de.Name(),
				Size:    info.Size(),
				ModTime: info.ModTime().UTC(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ModTime.After(out[j].ModTime)
	})
	if out == nil {
		out = []SQLBackupItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (m *Module) handleBackupDatabase(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效数据库 ID")
		return
	}
	dbRec, err := m.store.GetDatabase(ctx, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "DB_NOT_FOUND", "数据库不存在")
		return
	}
	actor, ip := m.actorIP(r)
	rootPass := m.engineRootPassword(ctx, dbRec.Engine)
	fileName := fmt.Sprintf("%s-%s.sql.gz", dbRec.Name, time.Now().UTC().Format("20060102-150405.000"))
	outPath := filepath.Join(m.dbBackupDir(dbRec.Engine, dbRec.Name), fileName)

	tRec, err := m.tasks.Submit(ctx, "db.backup."+dbRec.Name, "db:"+dbRec.Name, actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		fmt.Fprintf(logOut, "Dumping %s database %s -> %s...\n", dbRec.Engine, dbRec.Name, fileName)
		setProgress(30)
		if err := dumpDatabaseGzip(bgCtx, dbRec.Engine, dbRec.Name, rootPass, outPath); err != nil {
			_ = m.store.WriteAudit(bgCtx, actor, ip, "db.backup", dbRec.Engine+":"+dbRec.Name, "failed", err.Error())
			return err
		}
		_ = m.store.WriteAudit(bgCtx, actor, ip, "db.backup", dbRec.Engine+":"+dbRec.Name, "success", fileName)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleRestoreDatabase(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_ID", "无效数据库 ID")
		return
	}
	dbRec, err := m.store.GetDatabase(ctx, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "DB_NOT_FOUND", "数据库不存在")
		return
	}
	var req struct {
		BackupName string `json:"backup_name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求格式无效")
		return
	}
	cleanName := strings.TrimSpace(req.BackupName)
	if cleanName == "" || filepath.Base(cleanName) != cleanName || !strings.HasSuffix(cleanName, ".sql.gz") {
		writeErr(w, http.StatusBadRequest, "INVALID_BACKUP_NAME", "非法的 SQL 备份文件名")
		return
	}
	inPath := filepath.Join(m.dbBackupDir(dbRec.Engine, dbRec.Name), cleanName)
	if _, err := os.Stat(inPath); err != nil {
		writeErr(w, http.StatusNotFound, "BACKUP_NOT_FOUND", "SQL 备份文件不存在")
		return
	}

	actor, ip := m.actorIP(r)
	rootPass := m.engineRootPassword(ctx, dbRec.Engine)

	tRec, err := m.tasks.Submit(ctx, "db.restore."+dbRec.Name, "db:"+dbRec.Name, actor, func(bgCtx context.Context, logOut io.Writer, setProgress func(int)) error {
		fmt.Fprintf(logOut, "Restoring %s into %s database %s...\n", cleanName, dbRec.Engine, dbRec.Name)
		setProgress(35)
		if err := restoreDatabaseGzip(bgCtx, dbRec.Engine, dbRec.Name, rootPass, inPath); err != nil {
			_ = m.store.WriteAudit(bgCtx, actor, ip, "db.restore", dbRec.Engine+":"+dbRec.Name, "failed", err.Error())
			return err
		}
		_ = m.store.WriteAudit(bgCtx, actor, ip, "db.restore", dbRec.Engine+":"+dbRec.Name, "success", cleanName)
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TASK_SUBMIT_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"task_id": tRec.ID})
}

func (m *Module) handleFlushRedis(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	appRec, err := m.store.GetApp(ctx, "redis")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "REDIS_NOT_INSTALLED", "Redis 尚未安装")
		return
	}
	var req struct {
		DBIndex int `json:"db_index"` // -1 for FLUSHALL, 0..15 for FLUSHDB
	}
	req.DBIndex = -1
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)

	host := appRec.Params["bind"]
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	port := appRec.Params["port"]
	if port == "" {
		port = "6379"
	}
	secMap, _ := m.executor.DecryptSecrets(appRec)
	if err := flushRedisInstance(ctx, host, port, secMap["password"], req.DBIndex); err != nil {
		writeErr(w, http.StatusBadRequest, "REDIS_FLUSH_FAILED", err.Error())
		return
	}
	m.audit(r, "redis.flush", fmt.Sprintf("db=%d", req.DBIndex), "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"flushed": true})
}

func (m *Module) engineRootPassword(ctx context.Context, engine string) string {
	appRec, err := m.store.GetApp(ctx, engine)
	if err != nil {
		return ""
	}
	secMap, err := m.executor.DecryptSecrets(appRec)
	if err != nil {
		return ""
	}
	if engine == "postgresql" {
		return secMap["superuser_password"]
	}
	return secMap["root_password"]
}

func (m *Module) actorIP(r *http.Request) (string, string) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		return claims.Username, claims.ClientIP
	}
	return "admin", "127.0.0.1"
}

func (m *Module) audit(r *http.Request, action, target, result, detail string) {
	actor, ip := m.actorIP(r)
	_ = m.store.WriteAudit(r.Context(), actor, ip, action, target, result, detail)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"detail":  map[string]any{},
		},
	})
}
