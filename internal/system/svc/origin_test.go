package svc

import "testing"

func TestApkInitScripts(t *testing.T) {
	files := apkInitScripts("P:openssh\nF:etc/init.d\nR:sshd\nF:usr/bin\nR:ssh\n\nP:other\nR:unrelated\n")
	if len(files) != 1 || !files["sshd"] {
		t.Fatalf("unexpected init script ownership: %v", files)
	}
}

func TestSystemdOrigin(t *testing.T) {
	m := &systemdManager{}
	for path, want := range map[string]string{"": "unknown", "/usr/lib/systemd/system/sshd.service": "system", "/run/systemd/transient/sample.service": "system"} {
		if got := m.fileOrigin(path); got != want {
			t.Errorf("fileOrigin(%q) = %q, want %q", path, got, want)
		}
	}
}
