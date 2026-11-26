package main

import (
	"errors"
	"os"
	"testing"
)

// TestIsTokenDeviceMismatch 锁定 20403 的识别标记 —— exchangeTokenCandidates
// 把业务码拼在 "upstream code=20403 (...)" 里，重试逻辑只认这个。
func TestIsTokenDeviceMismatch(t *testing.T) {
	real := errors.New(`ExchangeToken failed: https://api.trae.cn/trae/api/v3/oauth/ExchangeToken => HTTP 401 upstream code=20403 (Token device not match.)`)
	if !isTokenDeviceMismatch(real) {
		t.Error("20403 error must be recognized")
	}
	for _, other := range []error{
		nil,
		errors.New(`ExchangeToken failed: https://... => HTTP 401 upstream code=20401 (device limit)`),
		errors.New("ExchangeToken failed: https://... => HTTP 404 page not found"),
		errors.New("dial tcp: connection refused"),
	} {
		if isTokenDeviceMismatch(other) {
			t.Errorf("must not match %v", other)
		}
	}
}

// TestBootstrapIdentityForRetry: 20403 重试只允许复用磁盘上已存在的 bootstrap
// 身份（授权页实际携带的那个），绝不在重试路径现铸第三个身份。
func TestBootstrapIdentityForRetry(t *testing.T) {
	dir := t.TempDir()
	lc := &loginCtx{authDir: dir, variant: "cn", deviceID: "1111111111111111", machineID: "aaaa-bbbb"}
	lc.devicePublicKey = "derived-pub"

	if got := bootstrapIdentityForRetry(lc); got != nil {
		t.Fatalf("no identity file: want nil (must not mint), got %+v", got)
	}
	if _, err := os.Stat(deviceIdentityPath(dir, "cn")); !os.IsNotExist(err) {
		t.Fatal("bootstrapIdentityForRetry must never create the identity file")
	}

	// 磁盘上有 bootstrap 身份且与当前（派生）身份不同 → 可用于重试。
	if err := persistDeviceIdentity(dir, &deviceIdentity{
		DeviceID: "2222222222222222", MachineID: "cccc-dddd",
		DevicePublicKey: "boot-pub", DevicePrivateKey: "boot-priv", Variant: "cn",
	}); err != nil {
		t.Fatalf("persist: %v", err)
	}
	got := bootstrapIdentityForRetry(lc)
	if got == nil || got.DeviceID != "2222222222222222" || got.DevicePublicKey != "boot-pub" {
		t.Fatalf("want bootstrap identity, got %+v", got)
	}

	// 与当前身份完全相同时重试没有意义 → nil。
	lc.deviceID, lc.machineID = "2222222222222222", "cccc-dddd"
	if got := bootstrapIdentityForRetry(lc); got != nil {
		t.Errorf("identity equal to current one: want nil, got %+v", got)
	}

	// 缺密钥的身份不能用于交换（20405）→ nil。
	lc.deviceID, lc.machineID = "1111111111111111", "aaaa-bbbb"
	if err := persistDeviceIdentity(dir, &deviceIdentity{
		DeviceID: "3333333333333333", MachineID: "eeee-ffff", Variant: "cn",
	}); err != nil {
		t.Fatalf("persist: %v", err)
	}
	if got := bootstrapIdentityForRetry(lc); got != nil {
		t.Errorf("keyless identity: want nil, got %+v", got)
	}
}
