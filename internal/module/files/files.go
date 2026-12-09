package files

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	osuser "os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/ipc"
	"github.com/NotPeppa/ZeroPanel/internal/mcp"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	"golang.org/x/sys/unix"
)

const (
	maxTextEditBytes  = 2 * 1024 * 1024  // 2 MiB text editor limit
	maxChunkSizeBytes = 32 * 1024 * 1024 // 32 MiB per upload chunk
)

var protectedSystemPaths = map[string]bool{
	"/": true, "/bin": true, "/sbin": true, "/usr": true, "/etc": true,
	"/lib": true, "/lib64": true, "/proc": true, "/sys": true, "/dev": true,
	"/boot": true, "/root": true, "/var": true, "/run": true,
}

type Module struct {
	store    *store.Store
	rootJail string // "/" in production; can be set to a temp dir in isolated tests
}

func New(st *store.Store, rootJail string) *Module {
	if strings.TrimSpace(rootJail) == "" {
		rootJail = "/"
	}
	return &Module{
		store:    st,
		rootJail: filepath.Clean(rootJail),
	}
}

func (m *Module) ID() string                                 { return "files" }
func (m *Module) Name() string                               { return "文件管理" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error            { return nil }
func (m *Module) Stop(ctx context.Context) error             { return nil }

func (m *Module) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/nodes/{node}/files/list", m.handleList)
	mux.HandleFunc("GET /api/v1/nodes/{node}/files/content", m.handleReadContent)
	mux.HandleFunc("PUT /api/v1/nodes/{node}/files/content", m.handleWriteContent)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/mkdir", m.handleMkdir)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/touch", m.handleTouch)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/rename", m.handleRename)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/delete", m.handleDelete)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/chmod", m.handleChmod)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/chown", m.handleChown)
	mux.HandleFunc("GET /api/v1/nodes/{node}/files/download", m.handleDownload)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/upload/chunk", m.handleUploadChunk)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/compress", m.handleCompress)
	mux.HandleFunc("POST /api/v1/nodes/{node}/files/extract", m.handleExtract)
}

func (m *Module) resolvePath(userPath string) (realPath string, virtualPath string, err error) {
	cleaned := filepath.Clean("/" + strings.TrimSpace(userPath))
	joined := filepath.Join(m.rootJail, strings.TrimPrefix(cleaned, "/"))
	if cleaned == "/" {
		// Operations on the jail root must validate the root itself.
		realPath, err = security.ResolveTrustedRootDir(joined)
	} else {
		realPath, err = security.ResolveTrustedParent(joined)
	}
	if err != nil {
		return "", "", err
	}
	if err := m.checkJail(realPath); err != nil {
		return "", "", err
	}
	return realPath, cleaned, nil
}

func (m *Module) checkJail(path string) error {
	if m.rootJail == "/" {
		return nil
	}
	root, err := security.ResolveTrustedRootDir(m.rootJail)
	if err != nil {
		return err
	}
	if path != root && !strings.HasPrefix(path, root+string(os.PathSeparator)) {
		return errors.New("路径越界拒绝访问")
	}
	return nil
}

type FileEntry struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	IsDir     bool      `json:"is_dir"`
	IsSymlink bool      `json:"is_symlink"`
	Size      int64     `json:"size"`
	ModeOctal string    `json:"mode_octal"`
	ModeStr   string    `json:"mode_str"`
	Owner     string    `json:"owner"`
	Group     string    `json:"group"`
	ModTime   time.Time `json:"mod_time"`
}

func (m *Module) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	reqPath := q.Get("path")
	if reqPath == "" {
		reqPath = "/"
	}
	realDir, virtDir, err := m.resolvePath(reqPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	dir, err := security.OpenTrustedDir(realDir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	defer dir.Close()
	realDir = dir.Name()
	if err := m.checkJail(realDir); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok && claims.IsRestrictedAPIKey() {
		if mcp.IsSensitivePathBlockedForMCP(realDir) {
			writeErr(w, http.StatusForbidden, "SENSITIVE_PATH_BLOCKED", "受限 API Key 禁止访问敏感凭据目录")
			return
		}
	}

	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	size, _ := strconv.Atoi(q.Get("size"))
	if size < 1 || size > 500 {
		size = 100
	}
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))

	dirEntries, err := dir.ReadDir(-1)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "READ_DIR_FAILED", err.Error())
		return
	}

	var matched []os.DirEntry
	for _, de := range dirEntries {
		if search != "" && !strings.Contains(strings.ToLower(de.Name()), search) {
			continue
		}
		matched = append(matched, de)
	}

	sort.Slice(matched, func(i, j int) bool {
		di, dj := matched[i].IsDir(), matched[j].IsDir()
		if di != dj {
			return di
		}
		return strings.ToLower(matched[i].Name()) < strings.ToLower(matched[j].Name())
	})

	total := len(matched)
	start := (page - 1) * size
	if start > total {
		start = total
	}
	end := start + size
	if end > total {
		end = total
	}

	uidCache := make(map[int]string)
	gidCache := make(map[int]string)

	items := make([]FileEntry, 0, end-start)
	for _, de := range matched[start:end] {
		fullReal := filepath.Join(realDir, de.Name())
		fullVirt := filepath.Join(virtDir, de.Name())
		var info unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), de.Name(), &info, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		isSym := info.Mode&unix.S_IFMT == unix.S_IFLNK
		isDir := info.Mode&unix.S_IFMT == unix.S_IFDIR
		if isSym {
			if target, err := security.ResolveTrustedRootDir(fullReal); err == nil {
				isDir = m.checkJail(target) == nil
			}
		}

		uid, gid := int(info.Uid), int(info.Gid)
		owner, haveOwner := uidCache[uid]
		group, haveGroup := gidCache[gid]
		if !haveOwner || !haveGroup {
			owner, group = resolveOwnerNames(uid, gid)
			uidCache[uid], gidCache[gid] = owner, group
		}
		mode := unixFileMode(uint32(info.Mode))

		items = append(items, FileEntry{
			Name:      de.Name(),
			Path:      fullVirt,
			IsDir:     isDir,
			IsSymlink: isSym,
			Size:      info.Size,
			ModeOctal: fmt.Sprintf("%04o", mode.Perm()),
			ModeStr:   mode.String(),
			Owner:     owner,
			Group:     group,
			ModTime:   time.Unix(info.Mtim.Unix()),
		})
	}

	parent := filepath.Dir(virtDir)
	writeJSON(w, http.StatusOK, map[string]any{
		"path":   virtDir,
		"parent": parent,
		"items":  items,
		"total":  total,
		"page":   page,
		"size":   size,
	})
}

func (m *Module) handleReadContent(w http.ResponseWriter, r *http.Request) {
	realPath, virtPath, err := m.resolvePath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok && claims.IsRestrictedAPIKey() {
		if mcp.IsSensitivePathBlockedForMCP(realPath) {
			writeErr(w, http.StatusForbidden, "SENSITIVE_PATH_BLOCKED", "受限 API Key 禁止读取敏感凭据文件")
			return
		}
	}
	f, err := security.OpenFileNoFollow(realPath)
	if err != nil {
		writeErr(w, http.StatusNotFound, "FILE_NOT_FOUND", err.Error())
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeErr(w, http.StatusBadRequest, "NOT_REGULAR_FILE", "仅支持在编辑器中打开普通文件")
		return
	}
	if info.Size() > maxTextEditBytes {
		writeErr(w, http.StatusBadRequest, "FILE_TOO_LARGE", "文件超过 2 MB，请下载到本地编辑")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTextEditBytes+1))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "READ_FAILED", err.Error())
		return
	}
	if len(raw) > maxTextEditBytes {
		writeErr(w, http.StatusBadRequest, "FILE_TOO_LARGE", "文件超过 2 MB，请下载到本地编辑")
		return
	}
	sample := raw
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		writeErr(w, http.StatusBadRequest, "BINARY_FILE", "检测到二进制文件，无法在文本编辑器中打开")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    virtPath,
		"content": string(raw),
		"size":    int64(len(raw)),
	})
}

func (m *Module) handleWriteContent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTextEditBytes+65536)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请求无效或文本超过 2 MB")
		return
	}
	realPath, virtPath, err := m.resolvePath(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}

	dir, err := security.OpenTrustedDir(filepath.Dir(realPath))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	defer dir.Close()
	dirFD, name := int(dir.Fd()), filepath.Base(realPath)
	mode := os.FileMode(0o640)
	var original unix.Stat_t
	exists := false
	if err := unix.Fstatat(dirFD, name, &original, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		switch original.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			writeErr(w, http.StatusForbidden, "SYMLINK_FORBIDDEN", "出于安全策略，禁止通过编辑器直接写入符号链接目标")
			return
		case unix.S_IFREG:
			mode = os.FileMode(original.Mode) & 0o777
			exists = true
		default:
			writeErr(w, http.StatusBadRequest, "NOT_REGULAR_FILE", "目标必须是普通文件")
			return
		}
	} else if !errors.Is(err, unix.ENOENT) {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	tmpFile, err := createTempAt(dir, ".zp-edit-")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_FAILED", err.Error())
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = unix.Unlinkat(dirFD, tmpFile.Name(), 0)
		}
	}()
	defer tmpFile.Close()
	if _, err := tmpFile.WriteString(req.Content); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_FAILED", err.Error())
		return
	}
	if err := tmpFile.Chmod(mode); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_FAILED", err.Error())
		return
	}
	if exists && os.Geteuid() == 0 {
		_ = tmpFile.Chown(int(original.Uid), int(original.Gid))
	} else {
		inheritDirOwnership(tmpFile, dir)
	}
	if err := tmpFile.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_FAILED", err.Error())
		return
	}
	if err := unix.Renameat(dirFD, tmpFile.Name(), dirFD, name); err != nil {
		writeErr(w, http.StatusInternalServerError, "RENAME_FAILED", err.Error())
		return
	}
	committed = true
	m.audit(r, "files.edit", virtPath, "success", fmt.Sprintf("bytes=%d", len(req.Content)))
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

func (m *Module) handleMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	realPath, virtPath, err := m.resolvePath(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	dir, err := security.OpenOrCreateTrustedDir(realPath, 0o750)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "MKDIR_FAILED", err.Error())
		return
	}
	defer dir.Close()
	if parent, err := openAt(dir, "..", unix.O_RDONLY|unix.O_DIRECTORY, 0); err == nil {
		inheritDirOwnership(dir, parent)
		_ = parent.Close()
	}
	m.audit(r, "files.mkdir", virtPath, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"created": true})
}

func (m *Module) handleTouch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	realPath, virtPath, err := m.resolvePath(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	dir, err := security.OpenTrustedDir(filepath.Dir(realPath))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	defer dir.Close()
	f, err := openAt(dir, filepath.Base(realPath), unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY, 0o640)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "TOUCH_FAILED", err.Error())
		return
	}
	inheritDirOwnership(f, dir)
	_ = f.Close()
	m.audit(r, "files.touch", virtPath, "success", "")
	writeJSON(w, http.StatusOK, map[string]any{"created": true})
}

func (m *Module) handleRename(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Src string `json:"src"`
		Dst string `json:"dst"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	realSrc, virtSrc, err := m.resolvePath(req.Src)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	realDst, virtDst, err := m.resolvePath(req.Dst)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	if protectedSystemPaths[virtSrc] {
		writeErr(w, http.StatusForbidden, "PROTECTED_PATH", "禁止移动系统关键目录")
		return
	}
	srcDir, err := security.OpenTrustedDir(filepath.Dir(realSrc))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	defer srcDir.Close()
	dstDir, err := security.OpenTrustedDir(filepath.Dir(realDst))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	defer dstDir.Close()
	if err := unix.Renameat(int(srcDir.Fd()), filepath.Base(realSrc), int(dstDir.Fd()), filepath.Base(realDst)); err != nil {
		writeErr(w, http.StatusBadRequest, "RENAME_FAILED", err.Error())
		return
	}
	m.audit(r, "files.rename", virtSrc, "success", "to="+virtDst)
	writeJSON(w, http.StatusOK, map[string]any{"renamed": true})
}

func (m *Module) handleDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Paths) == 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请提供要删除的路径列表")
		return
	}
	for _, p := range req.Paths {
		realPath, virtPath, err := m.resolvePath(p)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
			return
		}
		if protectedSystemPaths[virtPath] || realPath == m.rootJail {
			writeErr(w, http.StatusForbidden, "PROTECTED_PATH", fmt.Sprintf("禁止删除受保护的系统目录 %s", virtPath))
			return
		}
		dir, err := security.OpenTrustedDir(filepath.Dir(realPath))
		if os.IsNotExist(err) || errors.Is(err, unix.ENOENT) {
			continue
		}
		if err == nil {
			err = removeAllAt(dir, filepath.Base(realPath))
			_ = dir.Close()
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "DELETE_FAILED", err.Error())
			return
		}
		m.audit(r, "files.delete", virtPath, "success", "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": len(req.Paths)})
}

func (m *Module) handleChmod(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Mode      string `json:"mode"`
		Recursive bool   `json:"recursive"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(req.Mode), 8, 32)
	if err != nil || parsed > 0o7777 {
		writeErr(w, http.StatusBadRequest, "INVALID_MODE", "无效的八进制权限值（如 0755 或 0644）")
		return
	}
	realPath, virtPath, err := m.resolvePath(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	mode := os.FileMode(parsed)
	if req.Recursive {
		err = security.WalkNoFollow(realPath, func(dirFD int, name, _ string, st security.SafeStat) error {
			if !st.IsRegular() && !st.IsDir() {
				return nil
			}
			file, err := security.OpenVerifiedEntry(dirFD, name, st)
			if err != nil {
				return err
			}
			defer file.Close()
			return unix.Fchmod(int(file.Fd()), uint32(mode))
		})
	} else {
		err = security.ChmodPathNoFollow(realPath, mode)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "CHMOD_FAILED", err.Error())
		return
	}
	m.audit(r, "files.chmod", virtPath, "success", fmt.Sprintf("mode=%04o recursive=%v", parsed, req.Recursive))
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (m *Module) handleChown(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Owner     string `json:"owner"`
		Group     string `json:"group"`
		Recursive bool   `json:"recursive"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	realPath, virtPath, err := m.resolvePath(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}

	uid := -1
	if strings.TrimSpace(req.Owner) != "" {
		if u, err := osuser.Lookup(strings.TrimSpace(req.Owner)); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
		} else if n, err := strconv.Atoi(strings.TrimSpace(req.Owner)); err == nil {
			uid = n
		} else {
			writeErr(w, http.StatusBadRequest, "UNKNOWN_USER", fmt.Sprintf("系统用户 %q 不存在", req.Owner))
			return
		}
	}
	gid := -1
	if strings.TrimSpace(req.Group) != "" {
		if g, err := osuser.LookupGroup(strings.TrimSpace(req.Group)); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
		} else if n, err := strconv.Atoi(strings.TrimSpace(req.Group)); err == nil {
			gid = n
		} else {
			writeErr(w, http.StatusBadRequest, "UNKNOWN_GROUP", fmt.Sprintf("用户组 %q 不存在", req.Group))
			return
		}
	}

	if req.Recursive {
		err = security.WalkNoFollow(realPath, func(dirFD int, name, _ string, st security.SafeStat) error {
			if !st.IsRegular() && !st.IsDir() {
				return nil
			}
			file, err := security.OpenVerifiedEntry(dirFD, name, st)
			if err != nil {
				return err
			}
			defer file.Close()
			return file.Chown(uid, gid)
		})
	} else {
		err = security.ChownPathNoFollow(realPath, uid, gid)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "CHOWN_FAILED", err.Error())
		return
	}
	m.audit(r, "files.chown", virtPath, "success", fmt.Sprintf("owner=%s group=%s recursive=%v", req.Owner, req.Group, req.Recursive))
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (m *Module) handleDownload(w http.ResponseWriter, r *http.Request) {
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok && claims.IsRestrictedAPIKey() {
		writeErr(w, http.StatusForbidden, "INSUFFICIENT_SCOPE", "受限 API Key 禁止下载服务器文件")
		return
	}
	realPath, _, err := m.resolvePath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	f, err := security.OpenFileNoFollow(realPath)
	if err != nil {
		writeErr(w, http.StatusNotFound, "FILE_NOT_FOUND", err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		writeErr(w, http.StatusBadRequest, "NOT_REGULAR_FILE", "仅支持下载单个普通文件（目录请先压缩）")
		return
	}
	filename := strings.ReplaceAll(filepath.Base(realPath), `"`, "_")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
}

// handleUploadChunk streams raw file chunks directly to Core without temporary buffering in Gateway (§5.2 Rule 7).
func (m *Module) handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dirParam := q.Get("dir")
	fileName := filepath.Base(strings.TrimSpace(q.Get("name")))
	uploadID := strings.TrimSpace(q.Get("upload_id"))
	idx, err1 := strconv.Atoi(q.Get("index"))
	total, err2 := strconv.Atoi(q.Get("total"))
	if fileName == "" || fileName == "." || fileName == "/" || uploadID == "" || err1 != nil || err2 != nil || idx < 0 || total < 1 || idx >= total {
		writeErr(w, http.StatusBadRequest, "INVALID_UPLOAD_PARAMS", "无效的分片上传参数")
		return
	}

	realDir, virtDir, err := m.resolvePath(dirParam)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	dir, err := security.OpenTrustedDir(realDir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "DIR_NOT_FOUND", err.Error())
		return
	}
	defer dir.Close()
	if err := m.checkJail(dir.Name()); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	dirFD := int(dir.Fd())

	partName := fmt.Sprintf(".zp-upload-%s.part", security.SHA256Hex(uploadID + "|" + fileName)[:16])
	flags := unix.O_WRONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if idx == 0 {
		flags |= unix.O_CREAT | unix.O_TRUNC
	} else {
		flags |= unix.O_APPEND
	}

	partFD, err := unix.Openat(dirFD, partName, flags, 0o640)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "OPEN_PART_FAILED", err.Error())
		return
	}
	out := os.NewFile(uintptr(partFD), partName)
	if pst, err := out.Stat(); err != nil || !pst.Mode().IsRegular() {
		_ = out.Close()
		writeErr(w, http.StatusBadRequest, "OPEN_PART_FAILED", "拒绝写入非普通上传分片文件")
		return
	}
	limitedBody := http.MaxBytesReader(w, r.Body, maxChunkSizeBytes)
	written, copyErr := io.Copy(out, limitedBody)
	completed := idx == total-1
	if copyErr == nil && completed {
		inheritDirOwnership(out, dir)
	}
	_ = out.Close()
	if copyErr != nil {
		_ = unix.Unlinkat(dirFD, partName, 0)
		writeErr(w, http.StatusBadRequest, "WRITE_CHUNK_FAILED", copyErr.Error())
		return
	}

	if completed {
		if err := unix.Renameat(dirFD, partName, dirFD, fileName); err != nil {
			_ = unix.Unlinkat(dirFD, partName, 0)
			writeErr(w, http.StatusInternalServerError, "FINALIZE_UPLOAD_FAILED", err.Error())
			return
		}
		m.audit(r, "files.upload", filepath.Join(virtDir, fileName), "success", fmt.Sprintf("chunks=%d", total))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"index":     idx,
		"written":   written,
		"completed": completed,
	})
}

func (m *Module) handleCompress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths  []string `json:"paths"`
		Output string   `json:"output"`
		Format string   `json:"format"` // "tar.gz" | "zip"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Paths) == 0 || strings.TrimSpace(req.Output) == "" {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", "请提供压缩源路径与输出文件路径")
		return
	}

	var realSources []string
	for _, p := range req.Paths {
		rp, _, err := m.resolvePath(p)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
			return
		}
		realSources = append(realSources, rp)
	}
	realOut, virtOut, err := m.resolvePath(req.Output)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	if err := CompressPaths(realSources, realOut, req.Format); err != nil {
		writeErr(w, http.StatusBadRequest, "COMPRESS_FAILED", err.Error())
		return
	}
	m.audit(r, "files.compress", virtOut, "success", fmt.Sprintf("sources=%d", len(realSources)))
	writeJSON(w, http.StatusOK, map[string]any{"output": virtOut})
}

func (m *Module) handleExtract(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Archive string `json:"archive"`
		DestDir string `json:"dest_dir"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_JSON", err.Error())
		return
	}
	realArc, virtArc, err := m.resolvePath(req.Archive)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	destInput := req.DestDir
	if strings.TrimSpace(destInput) == "" {
		destInput = filepath.Dir(virtArc)
	}
	realDest, virtDest, err := m.resolvePath(destInput)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	dest, err := security.OpenOrCreateTrustedDir(realDest, 0o750)
	if err == nil {
		defer dest.Close()
		err = m.checkJail(dest.Name())
		if err == nil {
			err = extractArchiveInto(realArc, dest)
		}
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "EXTRACT_FAILED", err.Error())
		return
	}
	m.audit(r, "files.extract", virtArc, "success", "dest="+virtDest)
	writeJSON(w, http.StatusOK, map[string]any{"dest_dir": virtDest})
}

func (m *Module) audit(r *http.Request, action, target, result, detail string) {
	if m.store == nil {
		return
	}
	actor, ip := "admin", "127.0.0.1"
	if claims, ok := ipc.ClaimsFromContext(r.Context()); ok {
		actor = claims.Username
		ip = claims.ClientIP
	}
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
