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
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
)

const (
	maxTextEditBytes   = 2 * 1024 * 1024  // 2 MiB text editor limit
	maxChunkSizeBytes  = 32 * 1024 * 1024 // 32 MiB per upload chunk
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

func (m *Module) ID() string                                { return "files" }
func (m *Module) Name() string                              { return "文件管理" }
func (m *Module) Available(p system.Platform) (bool, string) { return true, "" }
func (m *Module) Start(ctx context.Context) error           { return nil }
func (m *Module) Stop(ctx context.Context) error            { return nil }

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
	if m.rootJail == "/" {
		return cleaned, cleaned, nil
	}
	joined := filepath.Join(m.rootJail, strings.TrimPrefix(cleaned, "/"))
	prefix := m.rootJail + string(os.PathSeparator)
	if joined != m.rootJail && !strings.HasPrefix(joined, prefix) {
		return "", "", errors.New("路径越界拒绝访问")
	}
	return joined, cleaned, nil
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

	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	size, _ := strconv.Atoi(q.Get("size"))
	if size < 1 || size > 500 {
		size = 100
	}
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))

	dirEntries, err := os.ReadDir(realDir)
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
		info, err := os.Lstat(fullReal)
		if err != nil {
			continue
		}
		isSym := info.Mode()&os.ModeSymlink != 0
		isDir := info.IsDir()
		if isSym {
			if targetInfo, err := os.Stat(fullReal); err == nil {
				isDir = targetInfo.IsDir()
			}
		}

		owner, group := "-", "-"
		if uid, gid, ok := fileOwnerIDs(info); ok {
			var okU, okG bool
			if owner, okU = uidCache[uid]; !okU {
				owner, group = resolveOwnerNames(uid, gid)
				uidCache[uid] = owner
				gidCache[gid] = group
			} else if group, okG = gidCache[gid]; !okG {
				_, group = resolveOwnerNames(uid, gid)
				gidCache[gid] = group
			}
		}

		items = append(items, FileEntry{
			Name:      de.Name(),
			Path:      fullVirt,
			IsDir:     isDir,
			IsSymlink: isSym,
			Size:      info.Size(),
			ModeOctal: fmt.Sprintf("%04o", info.Mode().Perm()),
			ModeStr:   info.Mode().String(),
			Owner:     owner,
			Group:     group,
			ModTime:   info.ModTime(),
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
	info, err := os.Stat(realPath)
	if err != nil {
		writeErr(w, http.StatusNotFound, "FILE_NOT_FOUND", err.Error())
		return
	}
	if info.IsDir() {
		writeErr(w, http.StatusBadRequest, "IS_DIRECTORY", "无法将目录作为文本文件打开")
		return
	}
	if info.Size() > maxTextEditBytes {
		writeErr(w, http.StatusBadRequest, "FILE_TOO_LARGE", "文件超过 2 MB，请下载到本地编辑")
		return
	}
	raw, err := os.ReadFile(realPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "READ_FAILED", err.Error())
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
		"size":    info.Size(),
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

	var mode os.FileMode = 0o640
	var origUID, origGID int = -1, -1
	if st, err := os.Stat(realPath); err == nil {
		if st.IsDir() {
			writeErr(w, http.StatusBadRequest, "IS_DIRECTORY", "目标是目录")
			return
		}
		mode = st.Mode().Perm()
		if u, g, ok := fileOwnerIDs(st); ok {
			origUID, origGID = u, g
		}
	}

	tmpPath := realPath + ".zp-edit.tmp"
	if err := os.WriteFile(tmpPath, []byte(req.Content), mode); err != nil {
		writeErr(w, http.StatusInternalServerError, "WRITE_FAILED", err.Error())
		return
	}
	if origUID >= 0 && os.Geteuid() == 0 {
		_ = os.Chown(tmpPath, origUID, origGID)
	} else {
		inheritParentOwnership(tmpPath, filepath.Dir(realPath))
	}
	if err := os.Rename(tmpPath, realPath); err != nil {
		_ = os.Remove(tmpPath)
		writeErr(w, http.StatusInternalServerError, "RENAME_FAILED", err.Error())
		return
	}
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
	if err := os.MkdirAll(realPath, 0o750); err != nil {
		writeErr(w, http.StatusBadRequest, "MKDIR_FAILED", err.Error())
		return
	}
	inheritParentOwnership(realPath, filepath.Dir(realPath))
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
	f, err := os.OpenFile(realPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "TOUCH_FAILED", err.Error())
		return
	}
	_ = f.Close()
	inheritParentOwnership(realPath, filepath.Dir(realPath))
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
	if err := os.Rename(realSrc, realDst); err != nil {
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
		if err := os.RemoveAll(realPath); err != nil {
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
		err = filepath.Walk(realPath, func(cur string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info.Mode()&os.ModeSymlink != 0 {
				return walkErr
			}
			return os.Chmod(cur, mode)
		})
	} else {
		err = os.Chmod(realPath, mode)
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
		err = filepath.Walk(realPath, func(cur string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			return os.Lchown(cur, uid, gid)
		})
	} else {
		err = os.Lchown(realPath, uid, gid)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, "CHOWN_FAILED", err.Error())
		return
	}
	m.audit(r, "files.chown", virtPath, "success", fmt.Sprintf("owner=%s group=%s recursive=%v", req.Owner, req.Group, req.Recursive))
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func (m *Module) handleDownload(w http.ResponseWriter, r *http.Request) {
	realPath, _, err := m.resolvePath(r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "INVALID_PATH", err.Error())
		return
	}
	f, err := os.Open(realPath)
	if err != nil {
		writeErr(w, http.StatusNotFound, "FILE_NOT_FOUND", err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		writeErr(w, http.StatusBadRequest, "NOT_REGULAR_FILE", "仅支持下载单个文件（目录请先压缩）")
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
	if st, err := os.Stat(realDir); err != nil || !st.IsDir() {
		writeErr(w, http.StatusBadRequest, "DIR_NOT_FOUND", "目标上传目录不存在")
		return
	}

	partName := fmt.Sprintf(".zp-upload-%s.part", security.SHA256Hex(uploadID+"|"+fileName)[:16])
	partPath := filepath.Join(realDir, partName)
	finalPath := filepath.Join(realDir, fileName)

	flags := os.O_WRONLY
	if idx == 0 {
		flags |= os.O_CREATE | os.O_TRUNC
	} else {
		flags |= os.O_APPEND
	}

	out, err := os.OpenFile(partPath, flags, 0o640)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "OPEN_PART_FAILED", err.Error())
		return
	}
	limitedBody := http.MaxBytesReader(w, r.Body, maxChunkSizeBytes)
	written, copyErr := io.Copy(out, limitedBody)
	_ = out.Close()
	if copyErr != nil {
		_ = os.Remove(partPath)
		writeErr(w, http.StatusBadRequest, "WRITE_CHUNK_FAILED", copyErr.Error())
		return
	}

	completed := idx == total-1
	if completed {
		inheritParentOwnership(partPath, realDir)
		if err := os.Rename(partPath, finalPath); err != nil {
			_ = os.Remove(partPath)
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
	inheritParentOwnership(realOut, filepath.Dir(realOut))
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
	if err := ExtractArchive(realArc, realDest); err != nil {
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
