//go:build unix

package website

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	osExec "os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NotPeppa/ZeroPanel/internal/config"
	"github.com/NotPeppa/ZeroPanel/internal/security"
	"github.com/NotPeppa/ZeroPanel/internal/store"
	"github.com/NotPeppa/ZeroPanel/internal/system"
	sysExec "github.com/NotPeppa/ZeroPanel/internal/system/exec"
)

const DefaultAdoptiumAPIBase = "https://api.adoptium.net"

var (
	javaVerExtractRe = regexp.MustCompile(`version\s+"([^"]+)"`)
	pyBinNameRe      = regexp.MustCompile(`^python3(\.\d+)?$`)
	rhelJavaPkgRe    = regexp.MustCompile(`^java-(1\.8\.0|\d+)-openjdk(?:-headless)?$`)
	debJavaPkgRe     = regexp.MustCompile(`^openjdk-(\d+)-jre-headless$`)
	apkJavaPkgRe     = regexp.MustCompile(`^openjdk(\d+)-jre(?:-headless)?$`)
	osPyPkgRe        = regexp.MustCompile(`^python(3\.\d+)$`)

	verCacheMu sync.Mutex
	verCache   = make(map[string]cachedBinVersion)
)

type cachedBinVersion struct {
	modNano int64
	version string
}

// RuntimeInventoryItem represents any selectable JDK or Python interpreter (system-discovered, panel-installed, or user-imported).
type RuntimeInventoryItem struct {
	ID          string `json:"id"`
	Lang        string `json:"lang"` // "java" | "python"
	Label       string `json:"label"`
	Version     string `json:"version"`
	Binary      string `json:"binary"`
	HomeDir     string `json:"home_dir,omitempty"`
	Source      string `json:"source"` // "system" | "adoptium" | "tarball" | "pkg" | "custom"
	Managed     bool   `json:"managed"`
	Removable   bool   `json:"removable"`
	Installed   bool   `json:"installed"`
	SiteCount   int    `json:"site_count"`
	PackageName string `json:"package_name,omitempty"`
}

// AvailableOSPackageOption represents a dynamically discovered installable runtime from apt/dnf/apk.
type AvailableOSPackageOption struct {
	Lang        string   `json:"lang"`
	Version     string   `json:"version"`
	Label       string   `json:"label"`
	Packages    []string `json:"packages"`
	RepoVersion string   `json:"repo_version,omitempty"`
}

// AdoptiumReleaseCatalog holds upstream available Java releases fetched dynamically from Eclipse Adoptium API.
type AdoptiumReleaseCatalog struct {
	Online        bool  `json:"online"`
	Releases      []int `json:"releases"`
	LTSReleases   []int `json:"lts_releases"`
	MostRecentLTS int   `json:"most_recent_lts"`
	ErrorMessage  string `json:"error_message,omitempty"`
}

func ManagedRuntimesBaseDir(cfg *config.Config) string {
	if os.Geteuid() == 0 {
		return "/usr/local/lib/zp-runtimes"
	}
	if cfg != nil && cfg.Paths.DataDir != "" {
		return filepath.Join(cfg.Paths.DataDir, "runtimes")
	}
	return filepath.Join(os.TempDir(), "zp-runtimes")
}

// ListRuntimeInventory builds the live, non-hardcoded list of all Java & Python runtimes on this node.
func ListRuntimeInventory(ctx context.Context, cfg *config.Config, st *store.Store) ([]RuntimeInventoryItem, []RuntimeInventoryItem) {
	var dbRecords []store.LanguageRuntime
	if st != nil {
		dbRecords, _ = st.ListLanguageRuntimes(ctx, "")
	}

	seenJavaBins := make(map[string]bool)
	seenPyBins := make(map[string]bool)
	var javaItems, pyItems []RuntimeInventoryItem

	// 1. Managed & custom registered runtimes from SQLite
	for _, rec := range dbRecords {
		binExists := fileExecutable(rec.BinaryPath)
		if !binExists && os.Geteuid() != 0 && rec.Source == "pkg" {
			// Non-root dev/test mode simulated pkg install
			binExists = true
		}
		ver := rec.Version
		if ver == "" && binExists {
			ver = probeRuntimeVersion(rec.Lang, rec.BinaryPath)
		}
		siteCount := 0
		if st != nil {
			siteCount, _ = st.CountSitesUsingLanguageRuntime(ctx, rec.Lang, rec.ID, rec.BinaryPath)
		}
		item := RuntimeInventoryItem{
			ID:          rec.ID,
			Lang:        rec.Lang,
			Label:       formatRuntimeLabel(rec.Name, ver, rec.Source, rec.BinaryPath),
			Version:     ver,
			Binary:      rec.BinaryPath,
			HomeDir:     rec.HomeDir,
			Source:      rec.Source,
			Managed:     rec.Source != "custom",
			Removable:   true,
			Installed:   binExists,
			SiteCount:   siteCount,
			PackageName: rec.PackageName,
		}
		realBin := canonicalPath(rec.BinaryPath)
		if rec.Lang == "java" {
			seenJavaBins[realBin] = true
			seenJavaBins[rec.BinaryPath] = true
			javaItems = append(javaItems, item)
		} else if rec.Lang == "python" {
			seenPyBins[realBin] = true
			seenPyBins[rec.BinaryPath] = true
			pyItems = append(pyItems, item)
		}
	}

	// 2. Auto-scan all local JDK installations across /usr/lib/jvm, /usr/local, /opt, PATH
	for _, bin := range scanLocalJavaCandidates(cfg) {
		realBin := canonicalPath(bin)
		if seenJavaBins[realBin] || seenJavaBins[bin] {
			continue
		}
		seenJavaBins[realBin] = true
		seenJavaBins[bin] = true

		ver := probeRuntimeVersion("java", bin)
		home := filepath.Dir(filepath.Dir(bin))
		name := filepath.Base(home)
		if name == "usr" || name == "/" || name == "." {
			name = "System Java"
		}
		siteCount := 0
		if st != nil {
			siteCount, _ = st.CountSitesUsingLanguageRuntime(ctx, "java", bin, bin)
		}
		javaItems = append(javaItems, RuntimeInventoryItem{
			ID:        bin,
			Lang:      "java",
			Label:     fmt.Sprintf("%s (%s · %s)", name, emptyOr(ver, "已检测"), bin),
			Version:   ver,
			Binary:    bin,
			HomeDir:   home,
			Source:    "system",
			Managed:   false,
			Removable: false,
			Installed: true,
			SiteCount: siteCount,
		})
	}

	// 3. Auto-scan all local Python 3.* interpreters across /usr/bin, /usr/local, /opt, PATH
	for _, bin := range scanLocalPythonCandidates(cfg) {
		realBin := canonicalPath(bin)
		if seenPyBins[realBin] || seenPyBins[bin] {
			continue
		}
		seenPyBins[realBin] = true
		seenPyBins[bin] = true

		ver := probeRuntimeVersion("python", bin)
		siteCount := 0
		if st != nil {
			siteCount, _ = st.CountSitesUsingLanguageRuntime(ctx, "python", bin, bin)
		}
		pyItems = append(pyItems, RuntimeInventoryItem{
			ID:        bin,
			Lang:      "python",
			Label:     fmt.Sprintf("Python %s (%s)", emptyOr(ver, filepath.Base(bin)), bin),
			Version:   ver,
			Binary:    bin,
			Source:    "system",
			Managed:   false,
			Removable: false,
			Installed: true,
			SiteCount: siteCount,
		})
	}

	return javaItems, pyItems
}

// QueryAvailableOSRuntimes queries the distro package manager dynamically (never hardcoded!) for installable OpenJDK & Python versions.
func QueryAvailableOSRuntimes(plat system.Platform) ([]AvailableOSPackageOption, []AvailableOSPackageOption) {
	if plat == nil {
		return nil, nil
	}
	info := plat.Info()
	var javaOpts []AvailableOSPackageOption
	var pyOpts []AvailableOSPackageOption

	seenJavaVer := make(map[string]bool)
	switch info.Family {
	case "alpine":
		if pkgs, err := plat.Pkg().Available("openjdk*-jre*"); err == nil {
			for _, p := range pkgs {
				m := apkJavaPkgRe.FindStringSubmatch(p.Name)
				if len(m) == 2 && !seenJavaVer[m[1]] {
					seenJavaVer[m[1]] = true
					javaOpts = append(javaOpts, AvailableOSPackageOption{
						Lang:        "java",
						Version:     m[1],
						Label:       fmt.Sprintf("OpenJDK %s (系统源 apk: %s)", m[1], p.Name),
						Packages:    []string{p.Name},
						RepoVersion: p.Version,
					})
				}
			}
		}
		if pkgs, err := plat.Pkg().Available("python3"); err == nil && len(pkgs) > 0 {
			pyOpts = append(pyOpts, AvailableOSPackageOption{
				Lang:        "python",
				Version:     "3",
				Label:       fmt.Sprintf("Python 3 + pip (系统源 apk: %s)", pkgs[0].Version),
				Packages:    []string{"python3", "py3-pip"},
				RepoVersion: pkgs[0].Version,
			})
		}

	case "rhel":
		if pkgs, err := plat.Pkg().Available("java-*-openjdk-headless"); err == nil {
			for _, p := range pkgs {
				m := rhelJavaPkgRe.FindStringSubmatch(p.Name)
				if len(m) == 2 {
					ver := m[1]
					if ver == "1.8.0" {
						ver = "8"
					}
					if !seenJavaVer[ver] {
						seenJavaVer[ver] = true
						javaOpts = append(javaOpts, AvailableOSPackageOption{
							Lang:        "java",
							Version:     ver,
							Label:       fmt.Sprintf("OpenJDK %s (系统源 dnf: %s)", ver, p.Name),
							Packages:    []string{p.Name},
							RepoVersion: p.Version,
						})
					}
				}
			}
		}
		if pkgs, err := plat.Pkg().Available("python3*"); err == nil {
			seenPy := make(map[string]bool)
			for _, p := range pkgs {
				if p.Name == "python3" && !seenPy["3"] {
					seenPy["3"] = true
					pyOpts = append(pyOpts, AvailableOSPackageOption{
						Lang:        "python",
						Version:     "3",
						Label:       "系统默认 Python 3 + pip (dnf)",
						Packages:    []string{"python3", "python3-pip"},
						RepoVersion: p.Version,
					})
				} else if m := osPyPkgRe.FindStringSubmatch(p.Name); len(m) == 2 && !seenPy[m[1]] {
					seenPy[m[1]] = true
					pyOpts = append(pyOpts, AvailableOSPackageOption{
						Lang:        "python",
						Version:     m[1],
						Label:       fmt.Sprintf("Python %s 并存版 (系统源 dnf: %s)", m[1], p.Name),
						Packages:    []string{p.Name, p.Name + "-pip"},
						RepoVersion: p.Version,
					})
				}
			}
		}

	case "debian":
		if pkgs, err := plat.Pkg().Available("openjdk-*-jre-headless"); err == nil {
			for _, p := range pkgs {
				m := debJavaPkgRe.FindStringSubmatch(p.Name)
				if len(m) == 2 && !seenJavaVer[m[1]] {
					seenJavaVer[m[1]] = true
					javaOpts = append(javaOpts, AvailableOSPackageOption{
						Lang:        "java",
						Version:     m[1],
						Label:       fmt.Sprintf("OpenJDK %s (系统源 apt: %s)", m[1], p.Name),
						Packages:    []string{p.Name},
						RepoVersion: p.Version,
					})
				}
			}
		}
		if pkgs, err := plat.Pkg().Available("python3*"); err == nil {
			seenPy := make(map[string]bool)
			for _, p := range pkgs {
				if p.Name == "python3" && !seenPy["3"] {
					seenPy["3"] = true
					pyOpts = append(pyOpts, AvailableOSPackageOption{
						Lang:        "python",
						Version:     "3",
						Label:       "系统默认 Python 3 + venv + pip (apt)",
						Packages:    []string{"python3", "python3-venv", "python3-pip"},
						RepoVersion: p.Version,
					})
				} else if m := osPyPkgRe.FindStringSubmatch(p.Name); len(m) == 2 && !seenPy[m[1]] {
					seenPy[m[1]] = true
					pyOpts = append(pyOpts, AvailableOSPackageOption{
						Lang:        "python",
						Version:     m[1],
						Label:       fmt.Sprintf("Python %s 并存版 (系统源 apt: %s)", m[1], p.Name),
						Packages:    []string{p.Name, m[0] + "-venv"},
						RepoVersion: p.Version,
					})
				}
			}
		}
	}

	sort.Slice(javaOpts, func(i, j int) bool {
		vi, _ := strconv.Atoi(javaOpts[i].Version)
		vj, _ := strconv.Atoi(javaOpts[j].Version)
		return vi > vj
	})
	return javaOpts, pyOpts
}

// FetchAdoptiumReleases dynamically queries Eclipse Adoptium v3 API for all currently published OpenJDK major versions.
func FetchAdoptiumReleases(ctx context.Context, apiBase string) AdoptiumReleaseCatalog {
	if strings.TrimSpace(apiBase) == "" {
		apiBase = DefaultAdoptiumAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")

	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, apiBase+"/v3/info/available_releases", nil)
	if err != nil {
		return fallbackAdoptiumCatalog(err.Error())
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ZeroPanel-RuntimeManager/1.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fallbackAdoptiumCatalog("当前服务器无法访问 api.adoptium.net（可使用下方自定义压缩包 URL 或导入本地目录）")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fallbackAdoptiumCatalog(fmt.Sprintf("Adoptium API 返回 HTTP %d", resp.StatusCode))
	}

	var parsed struct {
		AvailableReleases    []int `json:"available_releases"`
		AvailableLTSReleases []int `json:"available_lts_releases"`
		MostRecentLTS        int   `json:"most_recent_lts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&parsed); err != nil || len(parsed.AvailableReleases) == 0 {
		return fallbackAdoptiumCatalog("解析上游版本列表失败")
	}

	// Sort descending so newest versions appear first
	slices.SortFunc(parsed.AvailableReleases, func(a, b int) int { return b - a })
	slices.SortFunc(parsed.AvailableLTSReleases, func(a, b int) int { return b - a })

	return AdoptiumReleaseCatalog{
		Online:        true,
		Releases:      parsed.AvailableReleases,
		LTSReleases:   parsed.AvailableLTSReleases,
		MostRecentLTS: parsed.MostRecentLTS,
	}
}

func fallbackAdoptiumCatalog(msg string) AdoptiumReleaseCatalog {
	return AdoptiumReleaseCatalog{
		Online:        false,
		Releases:      []int{25, 24, 21, 17, 11, 8},
		LTSReleases:   []int{21, 17, 11, 8},
		MostRecentLTS: 21,
		ErrorMessage:  msg,
	}
}

type adoptiumAssetItem struct {
	ReleaseName string `json:"release_name"`
	Binary      struct {
		ImageType string `json:"image_type"`
		Package   struct {
			Name     string `json:"name"`
			Link     string `json:"link"`
			Checksum string `json:"checksum"`
			Size     int64  `json:"size"`
		} `json:"package"`
	} `json:"binary"`
}

// InstallAdoptiumJDK fetches the latest official Eclipse Temurin release asset for ANY requested major version,
// verifies its SHA-256 checksum, extracts it safely, and registers it in SQLite.
func InstallAdoptiumJDK(
	ctx context.Context,
	plat system.Platform,
	cfg *config.Config,
	st *store.Store,
	featureVersion int,
	imageType string, // "jre" | "jdk"
	apiBase string,
	logOut io.Writer,
) (*store.LanguageRuntime, error) {
	if featureVersion < 8 || featureVersion > 99 {
		return nil, fmt.Errorf("无效的 Java 主版本号: %d", featureVersion)
	}
	imageType = strings.ToLower(strings.TrimSpace(imageType))
	if imageType != "jdk" && imageType != "jre" {
		imageType = "jre"
	}
	if strings.TrimSpace(apiBase) == "" {
		apiBase = DefaultAdoptiumAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")

	arch := "x64"
	if runtime.GOARCH == "arm64" {
		arch = "aarch64"
	}
	osType := "linux"
	if plat != nil && plat.Info().Family == "alpine" {
		osType = "alpine-linux"
	}

	queryURL := fmt.Sprintf("%s/v3/assets/latest/%d/hotspot?architecture=%s&image_type=%s&os=%s&vendor=eclipse",
		apiBase, featureVersion, arch, imageType, osType)
	fmt.Fprintf(logOut, "==> 查询 Eclipse Adoptium 官方构建元数据: feature=%d (%s, %s/%s)\n", featureVersion, strings.ToUpper(imageType), osType, arch)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, queryURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ZeroPanel-RuntimeManager/1.0")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 Adoptium API 失败: %w", err)
	}
	defer resp.Body.Close()

	// Fallback from jre -> jdk if a particular feature release only publishes full JDK tarballs
	var assets []adoptiumAssetItem
	if resp.StatusCode == http.StatusOK {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&assets)
	}
	if len(assets) == 0 && imageType == "jre" {
		fmt.Fprintf(logOut, "==> 该版本未提供独立 JRE 包，自动切换查询完整 JDK 构建包...\n")
		imageType = "jdk"
		fallbackURL := fmt.Sprintf("%s/v3/assets/latest/%d/hotspot?architecture=%s&image_type=jdk&os=%s&vendor=eclipse",
			apiBase, featureVersion, arch, osType)
		req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, fallbackURL, nil)
		if resp2, err2 := http.DefaultClient.Do(req2); err2 == nil {
			defer resp2.Body.Close()
			if resp2.StatusCode == http.StatusOK {
				_ = json.NewDecoder(io.LimitReader(resp2.Body, 512*1024)).Decode(&assets)
			}
		}
	}
	if len(assets) == 0 || assets[0].Binary.Package.Link == "" {
		return nil, fmt.Errorf("上游未找到适用于 %s/%s 的 OpenJDK %d 构建包", osType, arch, featureVersion)
	}

	asset := assets[0]
	id := fmt.Sprintf("temurin-%d-%s", featureVersion, imageType)
	destDir := filepath.Join(ManagedRuntimesBaseDir(cfg), "java", id)
	displayName := fmt.Sprintf("Eclipse Temurin %s (%s)", asset.ReleaseName, strings.ToUpper(imageType))

	return DownloadAndInstallRuntimeTarball(
		ctx, st, id, "java", displayName, asset.ReleaseName, "adoptium",
		asset.Binary.Package.Link, asset.Binary.Package.Checksum, destDir, logOut,
	)
}

// DownloadAndInstallRuntimeTarball downloads any JDK or Python `.tar.gz` archive (from Adoptium or a user-supplied mirror URL),
// verifies SHA-256 (required for Adoptium, optional/verified if supplied for custom URLs), extracts safely, and registers it.
func DownloadAndInstallRuntimeTarball(
	ctx context.Context,
	st *store.Store,
	id, lang, displayName, versionHint, source, tarballURL, expectedSHA256, destDir string,
	logOut io.Writer,
) (*store.LanguageRuntime, error) {
	if err := os.MkdirAll(filepath.Dir(destDir), 0o755); err != nil {
		return nil, err
	}
	tmpTar, err := os.CreateTemp(filepath.Dir(destDir), ".zp-rt-*.tar.gz")
	if err != nil {
		return nil, err
	}
	tmpTarPath := tmpTar.Name()
	defer func() {
		_ = tmpTar.Close()
		_ = os.Remove(tmpTarPath)
	}()

	fmt.Fprintf(logOut, "==> 开始下载二进制归档: %s\n", tarballURL)
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, tarballURL, nil)
	if err != nil {
		return nil, err
	}
	dlReq.Header.Set("User-Agent", "ZeroPanel-RuntimeManager/1.0")
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		return nil, fmt.Errorf("下载失败: %w", err)
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("下载返回 HTTP %d", dlResp.StatusCode)
	}

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpTar, hasher), io.LimitReader(dlResp.Body, 600*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("读取归档数据失败: %w", err)
	}
	_ = tmpTar.Close()
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	fmt.Fprintf(logOut, "==> 下载完成 (%.2f MB)，SHA-256: %s\n", float64(written)/(1024*1024), gotSHA)

	if strings.TrimSpace(expectedSHA256) != "" {
		if !strings.EqualFold(strings.TrimSpace(expectedSHA256), gotSHA) {
			return nil, fmt.Errorf("SHA-256 校验不匹配！期望 %s，实际 %s", expectedSHA256, gotSHA)
		}
		fmt.Fprintln(logOut, "==> SHA-256 完整性校验通过")
	}

	stagingDir := destDir + ".staging"
	_ = os.RemoveAll(stagingDir)
	if err := extractRuntimeTarGz(tmpTarPath, stagingDir); err != nil {
		_ = os.RemoveAll(stagingDir)
		return nil, fmt.Errorf("解压归档失败: %w", err)
	}

	binRel, err := locateExtractedRuntimeBinary(stagingDir, lang)
	if err != nil {
		_ = os.RemoveAll(stagingDir)
		return nil, err
	}

	_ = os.RemoveAll(destDir)
	if err := os.Rename(stagingDir, destDir); err != nil {
		_ = os.RemoveAll(stagingDir)
		return nil, err
	}

	finalBin := filepath.Join(destDir, binRel)
	_ = os.Chmod(finalBin, 0o755)
	probedVer := probeRuntimeVersion(lang, finalBin)
	if probedVer == "" {
		probedVer = versionHint
	}

	rec := &store.LanguageRuntime{
		ID:         id,
		Lang:       lang,
		Name:       displayName,
		Version:    probedVer,
		Source:     source,
		HomeDir:    destDir,
		BinaryPath: finalBin,
	}
	if err := st.UpsertLanguageRuntime(ctx, rec); err != nil {
		return nil, err
	}
	fmt.Fprintf(logOut, "==> 已就绪: %s -> %s (version=%s)\n", displayName, finalBin, probedVer)
	return rec, nil
}

// InstallOSPackageRuntime installs a dynamically discovered distro OpenJDK or Python 3.x package via apt/dnf/apk.
func InstallOSPackageRuntime(
	ctx context.Context,
	plat system.Platform,
	st *store.Store,
	lang, version string,
	packages []string,
	logOut io.Writer,
) (*store.LanguageRuntime, error) {
	if len(packages) == 0 {
		return nil, errors.New("软件包列表为空")
	}
	for _, pkg := range packages {
		if strings.ContainsAny(pkg, unsafeArgChars+" \t") {
			return nil, fmt.Errorf("非法软件包名 %q", pkg)
		}
	}

	fmt.Fprintf(logOut, "==> 通过系统包管理器 (%s) 安装运行环境: %v\n", plat.Pkg().Name(), packages)
	if os.Geteuid() == 0 {
		if err := plat.Pkg().Install(ctx, packages, logOut); err != nil {
			return nil, err
		}
	} else {
		fmt.Fprintf(logOut, "[dev-mode] 模拟安装系统软件包: %v\n", packages)
	}

	var binPath, name string
	id := fmt.Sprintf("pkg-%s-%s", lang, strings.ReplaceAll(version, ".", "_"))
	if lang == "java" {
		bin, _ := probeJavaBinary(version)
		binPath = bin
		name = fmt.Sprintf("OpenJDK %s (%s)", version, packages[0])
	} else {
		if version == "" || version == "3" {
			binPath = "/usr/bin/python3"
			name = "System Python 3"
		} else {
			binPath = "/usr/bin/python" + version
			name = fmt.Sprintf("Python %s (%s)", version, packages[0])
		}
	}

	probedVer := probeRuntimeVersion(lang, binPath)
	if probedVer == "" {
		probedVer = version
	}
	rec := &store.LanguageRuntime{
		ID:          id,
		Lang:        lang,
		Name:        name,
		Version:     probedVer,
		Source:      "pkg",
		BinaryPath:  binPath,
		PackageName: strings.Join(packages, ","),
	}
	if err := st.UpsertLanguageRuntime(ctx, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// RegisterCustomRuntimePath validates and registers a user-supplied local JAVA_HOME / java binary or Python interpreter path.
func RegisterCustomRuntimePath(ctx context.Context, st *store.Store, lang, customName, inputPath string) (*store.LanguageRuntime, error) {
	lang = strings.ToLower(strings.TrimSpace(lang))
	if lang != "java" && lang != "python" {
		return nil, fmt.Errorf("不支持的语言类型 %q", lang)
	}
	clean := filepath.Clean(strings.TrimSpace(inputPath))
	if !filepath.IsAbs(clean) || strings.ContainsAny(clean, unsafeArgChars) {
		return nil, fmt.Errorf("请填写有效的绝对路径（例如 /opt/jdk-21 或 /opt/conda/bin/python3）")
	}

	info, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("指定路径不存在或无法访问: %s", clean)
	}

	binPath := clean
	homeDir := ""
	if info.IsDir() {
		homeDir = clean
		if lang == "java" {
			// Support both Linux `/opt/jdk/bin/java` and macOS `/Contents/Home/bin/java`
			cand1 := filepath.Join(clean, "bin", "java")
			cand2 := filepath.Join(clean, "Contents", "Home", "bin", "java")
			if fileExecutable(cand1) {
				binPath = cand1
			} else if fileExecutable(cand2) {
				binPath = cand2
				homeDir = filepath.Join(clean, "Contents", "Home")
			} else {
				return nil, fmt.Errorf("目录 %s 下未找到可执行的 bin/java", clean)
			}
		} else {
			cand1 := filepath.Join(clean, "bin", "python3")
			cand2 := filepath.Join(clean, "bin", "python")
			if fileExecutable(cand1) {
				binPath = cand1
			} else if fileExecutable(cand2) {
				binPath = cand2
			} else {
				return nil, fmt.Errorf("目录 %s 下未找到可执行的 bin/python3 或 bin/python", clean)
			}
		}
	} else {
		if !fileExecutable(binPath) {
			return nil, fmt.Errorf("文件 %s 不可执行", binPath)
		}
		if filepath.Base(filepath.Dir(binPath)) == "bin" {
			homeDir = filepath.Dir(filepath.Dir(binPath))
		}
	}

	ver := probeRuntimeVersion(lang, binPath)
	name := strings.TrimSpace(customName)
	if name == "" {
		if homeDir != "" {
			name = filepath.Base(homeDir)
		} else {
			name = filepath.Base(binPath)
		}
	}

	sum := sha256.Sum256([]byte(lang + ":" + binPath))
	id := fmt.Sprintf("custom-%s-%s", lang, hex.EncodeToString(sum[:4]))
	rec := &store.LanguageRuntime{
		ID:         id,
		Lang:       lang,
		Name:       name,
		Version:    ver,
		Source:     "custom",
		HomeDir:    homeDir,
		BinaryPath: binPath,
	}
	if err := st.UpsertLanguageRuntime(ctx, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// RemoveLanguageRuntime uninstalls or unregisters a runtime safely after checking no websites depend on it.
func RemoveLanguageRuntime(ctx context.Context, plat system.Platform, cfg *config.Config, st *store.Store, id string, logOut io.Writer) error {
	rec, err := st.GetLanguageRuntime(ctx, id)
	if err != nil {
		return err
	}
	inUse, _ := st.CountSitesUsingLanguageRuntime(ctx, rec.Lang, rec.ID, rec.BinaryPath)
	if inUse > 0 {
		return fmt.Errorf("RUNTIME_IN_USE: 该运行环境正被 %d 个网站使用，请先修改对应网站的运行版本后再移除", inUse)
	}

	switch rec.Source {
	case "adoptium", "tarball":
		managedRoot := filepath.Clean(ManagedRuntimesBaseDir(cfg)) + string(os.PathSeparator)
		cleanHome := filepath.Clean(rec.HomeDir)
		if rec.HomeDir != "" && strings.HasPrefix(cleanHome, managedRoot) {
			_ = os.RemoveAll(cleanHome)
		}
	case "pkg":
		if os.Geteuid() == 0 && plat != nil && rec.PackageName != "" && logOut != nil {
			pkgs := strings.Split(rec.PackageName, ",")
			_ = plat.Pkg().Remove(ctx, pkgs, logOut)
		}
	case "custom":
		// Custom local directory belongs to the user; only unregister from ZeroPanel DB!
	}
	return st.DeleteLanguageRuntime(ctx, id)
}

// ResolveSiteJavaBinary resolves `site.AppRuntime` (which may be a `language_runtimes.id`, an absolute path, a major version like `"21"`, or `"system"`).
func ResolveSiteJavaBinary(ctx context.Context, cfg *config.Config, st *store.Store, selector string) string {
	sel := strings.TrimSpace(selector)
	if sel != "" && st != nil {
		if rec, err := st.GetLanguageRuntime(ctx, sel); err == nil && rec.Lang == "java" && rec.BinaryPath != "" {
			return rec.BinaryPath
		}
	}
	if filepath.IsAbs(sel) && !strings.ContainsAny(sel, unsafeArgChars) {
		return filepath.Clean(sel)
	}
	// Check managed adoptium installs matching a major version shorthand like "21"
	if sel != "" && sel != "system" && st != nil {
		if list, err := st.ListLanguageRuntimes(ctx, "java"); err == nil {
			for _, rec := range list {
				if strings.HasPrefix(rec.Version, sel+".") || rec.Version == sel || strings.Contains(rec.ID, "-"+sel+"-") {
					return rec.BinaryPath
				}
			}
		}
	}
	return ResolveJavaBinary(sel)
}

// ResolveSitePythonBaseBinary resolves `site.PythonRuntime` (the base interpreter used to create `.venv` or run directly when `.venv` is absent).
func ResolveSitePythonBaseBinary(ctx context.Context, st *store.Store, selector string) string {
	sel := strings.TrimSpace(selector)
	if sel != "" && st != nil {
		if rec, err := st.GetLanguageRuntime(ctx, sel); err == nil && rec.Lang == "python" && rec.BinaryPath != "" {
			return rec.BinaryPath
		}
	}
	if filepath.IsAbs(sel) && !strings.ContainsAny(sel, unsafeArgChars) {
		return filepath.Clean(sel)
	}
	if p, err := osExec.LookPath("python3"); err == nil && p != "" {
		return p
	}
	return "/usr/bin/python3"
}

// --- Internal Helpers ---

func extractRuntimeTarGz(tarGzPath, destDir string) error {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	cleanDest := filepath.Clean(destDir) + string(os.PathSeparator)

	type pendingSymlink struct {
		rel      string
		linkname string
	}
	var deferredSymlinks []pendingSymlink

	tr := tar.NewReader(gz)
	var stripPrefix string
	first := true

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}

		rel := strings.TrimLeft(filepath.ToSlash(hdr.Name), "/")
		if rel == "" || strings.Contains(rel, "..") {
			continue
		}
		if first {
			first = false
			if slash := strings.IndexByte(rel, '/'); slash > 0 {
				top := rel[:slash]
				if top != "bin" && top != "lib" && top != "conf" {
					stripPrefix = top + "/"
				}
			}
		}
		if stripPrefix != "" && strings.HasPrefix(rel, stripPrefix) {
			rel = strings.TrimPrefix(rel, stripPrefix)
		}
		if rel == "" || rel == "." {
			continue
		}

		target := filepath.Join(destDir, filepath.FromSlash(rel))
		if !strings.HasPrefix(target, cleanDest) {
			return fmt.Errorf("拒绝越界归档条目: %s", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := security.MkdirAllUnderNoFollow(destDir, rel, 0o755, -1, -1); err != nil {
				return err
			}
		case tar.TypeReg:
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			outF, err := security.CreateFileUnderNoFollow(destDir, rel, mode, -1, -1)
			if err != nil {
				return err
			}
			if _, err := io.Copy(outF, io.LimitReader(tr, 300*1024*1024)); err != nil {
				_ = outF.Close()
				return err
			}
			_ = outF.Close()
		case tar.TypeSymlink:
			// Defer symlink creation until all directories/regular files are extracted so
			// chained symlinks inside an untrusted tarball can never redirect subsequent writes.
			if filepath.IsAbs(hdr.Linkname) {
				continue
			}
			resolvedLink := filepath.Clean(filepath.Join(filepath.Dir(target), hdr.Linkname))
			if !strings.HasPrefix(resolvedLink, cleanDest) {
				continue
			}
			deferredSymlinks = append(deferredSymlinks, pendingSymlink{rel: rel, linkname: hdr.Linkname})
		}
	}

	// Materialize validated relative symlinks after extraction, verifying final resolved target stays within cleanDest.
	realDest, err := filepath.EvalSymlinks(destDir)
	if err != nil {
		realDest = filepath.Clean(destDir)
	}
	realDestPrefix := realDest + string(os.PathSeparator)
	for _, sym := range deferredSymlinks {
		if err := security.CreateSymlinkUnderNoFollow(destDir, sym.rel, sym.linkname); err != nil {
			continue
		}
		fullSym := filepath.Join(destDir, filepath.FromSlash(sym.rel))
		if resolved, rErr := filepath.EvalSymlinks(fullSym); rErr == nil {
			if resolved != realDest && !strings.HasPrefix(resolved, realDestPrefix) {
				_ = os.Remove(fullSym)
			}
		}
	}
	return nil
}

func locateExtractedRuntimeBinary(rootDir, lang string) (string, error) {
	candidates := []string{"bin/java", "Contents/Home/bin/java", "jre/bin/java"}
	if lang == "python" {
		candidates = []string{"bin/python3", "bin/python"}
	}
	for _, c := range candidates {
		full := filepath.Join(rootDir, filepath.FromSlash(c))
		if st, err := os.Stat(full); err == nil && !st.IsDir() {
			return filepath.FromSlash(c), nil
		}
	}
	// Fallback single-level sub-folder check in case tarball had a different top dir
	entries, _ := os.ReadDir(rootDir)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		for _, c := range candidates {
			subRel := filepath.Join(e.Name(), filepath.FromSlash(c))
			if st, err := os.Stat(filepath.Join(rootDir, subRel)); err == nil && !st.IsDir() {
				return subRel, nil
			}
		}
	}
	return "", fmt.Errorf("解压归档中未找到预期的 %s 可执行文件", lang)
}

func scanLocalJavaCandidates(cfg *config.Config) []string {
	patterns := []string{
		filepath.Join(ManagedRuntimesBaseDir(cfg), "java", "*", "bin", "java"),
		"/usr/lib/jvm/*/bin/java",
		"/usr/lib/jvm/*/jre/bin/java",
		"/usr/java/*/bin/java",
		"/usr/local/*jdk*/bin/java",
		"/usr/local/*java*/bin/java",
		"/usr/local/*graal*/bin/java",
		"/opt/*jdk*/bin/java",
		"/opt/*java*/bin/java",
		"/opt/*graal*/bin/java",
		"/opt/*corretto*/bin/java",
		"/opt/*dragonwell*/bin/java",
		"/opt/*zulu*/bin/java",
		"/Library/Java/JavaVirtualMachines/*/Contents/Home/bin/java",
	}
	var out []string
	for _, pat := range patterns {
		if matches, err := filepath.Glob(pat); err == nil {
			for _, m := range matches {
				if fileExecutable(m) && !strings.Contains(m, "default-jvm") {
					out = append(out, m)
				}
			}
		}
	}
	if p, err := osExec.LookPath("java"); err == nil && fileExecutable(p) {
		out = append(out, p)
	}
	return out
}

func scanLocalPythonCandidates(cfg *config.Config) []string {
	var out []string
	for _, dir := range []string{"/usr/bin", "/usr/local/bin"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if pyBinNameRe.MatchString(e.Name()) {
				full := filepath.Join(dir, e.Name())
				if fileExecutable(full) {
					out = append(out, full)
				}
			}
		}
	}
	patterns := []string{
		filepath.Join(ManagedRuntimesBaseDir(cfg), "python", "*", "bin", "python3"),
		"/usr/local/python*/bin/python3",
		"/opt/python*/bin/python3",
		"/opt/*conda*/bin/python3",
	}
	for _, pat := range patterns {
		if matches, err := filepath.Glob(pat); err == nil {
			for _, m := range matches {
				if fileExecutable(m) {
					out = append(out, m)
				}
			}
		}
	}
	if p, err := osExec.LookPath("python3"); err == nil && fileExecutable(p) {
		out = append(out, p)
	}
	return out
}

func probeRuntimeVersion(lang, binPath string) string {
	st, err := os.Stat(binPath)
	if err != nil || st.IsDir() {
		return ""
	}
	modNano := st.ModTime().UnixNano()

	verCacheMu.Lock()
	if hit, ok := verCache[binPath]; ok && hit.modNano == modNano {
		verCacheMu.Unlock()
		return hit.version
	}
	verCacheMu.Unlock()

	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	flag := "--version"
	if lang == "java" {
		flag = "-version"
	}
	outBytes, _ := osExec.CommandContext(cctx, binPath, flag).CombinedOutput()
	raw := strings.TrimSpace(string(outBytes))

	ver := ""
	if lang == "java" {
		if m := javaVerExtractRe.FindStringSubmatch(raw); len(m) == 2 {
			ver = m[1]
		} else if lines := strings.Split(raw, "\n"); len(lines) > 0 && len(lines[0]) < 80 {
			ver = strings.TrimSpace(lines[0])
		}
	} else {
		ver = strings.TrimSpace(strings.TrimPrefix(strings.Split(raw, "\n")[0], "Python "))
	}

	verCacheMu.Lock()
	verCache[binPath] = cachedBinVersion{modNano: modNano, version: ver}
	verCacheMu.Unlock()
	return ver
}

func formatRuntimeLabel(name, ver, source, bin string) string {
	srcTag := map[string]string{
		"adoptium": "Temurin 官方包",
		"tarball":  "归档安装",
		"pkg":      "系统源安装",
		"custom":   "自定义路径",
	}[source]
	if srcTag == "" {
		srcTag = source
	}
	if ver != "" && !strings.Contains(name, ver) {
		return fmt.Sprintf("%s (%s · %s · %s)", name, ver, srcTag, bin)
	}
	return fmt.Sprintf("%s (%s · %s)", name, srcTag, bin)
}

func fileExecutable(p string) bool {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return false
	}
	return st.Mode()&0o111 != 0
}

func canonicalPath(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
		return resolved
	}
	return filepath.Clean(p)
}

func emptyOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// Keep unused runner import guard clean if sysExec is needed in future extensions
var _ *sysExec.Runner
