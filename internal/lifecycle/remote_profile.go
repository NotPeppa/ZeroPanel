package lifecycle

import (
	"context"
	"errors"
	"net/url"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type RemoteProfile struct {
	Endpoint    string `json:"endpoint"`
	Directory   string `json:"directory"`
	User        string `json:"user"`
	Secret      string `json:"secret,omitempty"`
	Region      string `json:"region"`
	ExplicitTLS bool   `json:"explicit_tls"`
}

func ValidRemote(t string) bool { return t == "s3" || t == "ftps" || t == "webdav" }
func RcloneInstalled() bool     { _, e := exec.LookPath("rclone"); return e == nil }

var regionName = regexp.MustCompile(`^[a-zA-Z0-9-]{1,64}$`)

func (p RemoteProfile) Validate(t string) error {
	if !ValidRemote(t) || p.User == "" || p.Secret == "" || strings.ContainsAny(p.User+p.Secret+p.Directory, "\x00\r\n") {
		return errors.New("账号、密钥或协议无效")
	}
	if strings.ContainsAny(p.Directory, ":\\") || strings.HasPrefix(p.Directory, "/") || (p.Directory != "" && (path.Clean(p.Directory) != p.Directory || p.Directory == "." || p.Directory == ".." || strings.HasPrefix(p.Directory, "../"))) {
		return errors.New("目录须为相对路径，不允许 ..")
	}
	if t == "s3" && (p.Directory == "" || (p.Region != "" && !regionName.MatchString(p.Region))) {
		return errors.New("请填写 bucket/目录及有效区域")
	}
	if t == "s3" && p.Endpoint == "" {
		return nil
	}
	raw := p.Endpoint
	if t == "ftps" {
		raw = "ftps://" + raw
	}
	u, e := url.Parse(raw)
	if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (t != "ftps" && u.Scheme != "https") || (t == "ftps" && u.Path != "") {
		return errors.New("地址无效：S3/WebDAV 仅允许 HTTPS，FTPS 请填主机[:端口]")
	}
	if u.Port() != "" {
		n, e := strconv.Atoi(u.Port())
		if e != nil || n < 1 || n > 65535 {
			return errors.New("无效端口")
		}
	}
	return nil
}

// Remote settings go to this subprocess only, never the command line, log or global environment.
func (p RemoteProfile) environment(ctx context.Context, t, bin string) ([]string, error) {
	if err := p.Validate(t); err != nil {
		return nil, err
	}
	m := map[string]string{}
	if t == "s3" {
		m["TYPE"] = "s3"
		m["PROVIDER"] = "Other"
		m["ACCESS_KEY_ID"] = p.User
		m["SECRET_ACCESS_KEY"] = p.Secret
		m["REGION"] = p.Region
		m["ENDPOINT"] = p.Endpoint
		if p.Endpoint == "" {
			m["PROVIDER"] = "AWS"
		}
	} else {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		obscure := exec.CommandContext(ctx, bin, "obscure", "-")
		obscure.Stdin = strings.NewReader(p.Secret)
		b, err := obscure.Output()
		if err != nil {
			return nil, errors.New("rclone 凭据转换失败")
		}
		m["USER"] = p.User
		m["PASS"] = strings.TrimSpace(string(b))
		if t == "webdav" {
			m["TYPE"] = "webdav"
			m["URL"] = p.Endpoint
			m["VENDOR"] = "other"
		} else {
			u, _ := url.Parse("ftps://" + p.Endpoint)
			m["TYPE"] = "ftp"
			m["HOST"] = u.Hostname()
			m["PORT"] = u.Port()
			if p.ExplicitTLS {
				m["EXPLICIT_TLS"] = "true"
				if m["PORT"] == "" {
					m["PORT"] = "21"
				}
			} else {
				m["TLS"] = "true"
				if m["PORT"] == "" {
					m["PORT"] = "990"
				}
			}
		}
	}
	var env []string
	for k, v := range m {
		env = append(env, "RCLONE_CONFIG_ZPBACKUP_"+k+"="+v)
	}
	return env, nil
}
