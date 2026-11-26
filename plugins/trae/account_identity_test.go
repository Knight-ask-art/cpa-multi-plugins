package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestBoundAccountIdentityAdoptsCredential 锁定 v0.12.80 的核心约束：
// 账号已有绑定的设备身份（旧凭据里的 deviceId + 密钥对）时，重新登录必须
// 沿用它 —— 服务端绑定不可重绑，派生身份在已存在的链上交换只会 20403。
func TestBoundAccountIdentityAdoptsCredential(t *testing.T) {
	dir := t.TempDir()
	const uid = "1215436933845536"
	if got := boundAccountIdentity(dir, "cn", uid); got != nil {
		t.Fatalf("empty dir: want nil, got %+v", got)
	}

	cred := map[string]any{
		"auth": map[string]any{
			"accessToken": "at-placeholder", "refreshToken": "rt-placeholder",
			"deviceId": "1461495339552013", "machineId": "491c74cb-a1ce-416a-8ac2-1b7e6bc6eda7",
			"devicePublicKey": "pub-pem", "devicePrivateKey": "priv-pem", "variant": "cn",
		},
		"account": map[string]any{"uid": uid},
	}
	raw, _ := json.Marshal(cred)
	if err := os.WriteFile(filepath.Join(dir, "trae-cn-"+uid+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}

	got := boundAccountIdentity(dir, "cn", uid)
	if got == nil {
		t.Fatal("want the credential's device identity, got nil")
	}
	if got.DeviceID != "1461495339552013" || got.DevicePublicKey != "pub-pem" || got.DevicePrivateKey != "priv-pem" {
		t.Errorf("adopted identity: %+v", got)
	}

	// 凭据被删掉后仍能复用（按账号落盘的记录）。
	if err := os.Remove(filepath.Join(dir, "trae-cn-"+uid+".json")); err != nil {
		t.Fatal(err)
	}
	again := boundAccountIdentity(dir, "cn", uid)
	if again == nil || again.DeviceID != "1461495339552013" {
		t.Fatalf("persisted account identity must survive credential removal, got %+v", again)
	}
	if _, err := os.Stat(accountIdentityPath(dir, uid)); err != nil {
		t.Errorf("account identity file missing: %v", err)
	}

	// 别的账号不共享该身份。
	if other := boundAccountIdentity(dir, "cn", "999"); other != nil {
		t.Errorf("another uid must not inherit the identity, got %+v", other)
	}
}

// TestBoundAccountIdentitySkipsKeylessCredential: 没有设备密钥的旧凭据不能用
// 于交换（会退化成 20405），必须跳过。
func TestBoundAccountIdentitySkipsKeylessCredential(t *testing.T) {
	dir := t.TempDir()
	cred := `{"auth":{"accessToken":"at","deviceId":"1461495339552013"},"account":{"uid":"42"}}`
	if err := os.WriteFile(filepath.Join(dir, "trae-cn-42.json"), []byte(cred), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := boundAccountIdentity(dir, "cn", "42"); got != nil {
		t.Fatalf("keyless credential: want nil, got %+v", got)
	}
}
