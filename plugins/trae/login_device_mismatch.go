package main

// v0.12.79: 20403 "Token device not match" 的登录自愈。
//
// 症状（2026-10-17 实测）：面板登录走到 ExchangeToken 即失败，
//
//	ExchangeToken failed: https://api.trae.cn/trae/api/v3/oauth/ExchangeToken
//	  => HTTP 401 upstream code=20403 (Token device not match.)
//
// 成因：v0.12.77 起登录分两阶段设备身份 —— 授权页 URL 携带的是本机
// **bootstrap** 身份（ensureLoginDeviceIdentity，账号未知时先打开授权页），
// 而回调 echo 出 uid 后、真正交换 AuthCode 时用的却是**按账号派生**的身份
// （applyDerivedIdentityCN）。若服务端把 AuthCode 绑定在签发它的那个设备上，
// 两条链路对不上就报 20403。
//
// 对策：交换被 20403 拒绝时，用授权页实际携带的 bootstrap 身份（磁盘上的
// .trae-device-identity-<variant>.json，只读、绝不现铸）原样重试一次。
// 重试成功即说明绑定落在 bootstrap 设备上：把该身份写回 loginCtx，后续
// 落盘凭证 / 绑定续期都用同一个设备，不再错位。只用一次重试，避免死循环。

import (
	"encoding/json"
	"log"
	"strings"

	"github.com/mmqz/cpa-multi-plugins/plugins/trae/upstream"
)

// cnAuthCodeExchangeResult 是一次 AuthCode 交换的结果，带上实际使用的设备
// 身份 —— 20403 重试可能换成 bootstrap 身份，落盘必须跟着换。
type cnAuthCodeExchangeResult struct {
	Raw              []byte
	DevicePublicKey  string
	DevicePrivateKey string
}

// isTokenDeviceMismatch 判断 ExchangeToken 的错误是否为上游业务码 20403
// （"Token device not match"）。exchangeTokenCandidates 把业务码拼进
// "... upstream code=20403 (...)" 的错误串里，这里按该标记识别。
func isTokenDeviceMismatch(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "code=20403")
}

// cnAuthCodeTokenBody 构造 CN AuthCode 交换的请求体。
func cnAuthCodeTokenBody(lc *loginCtx, deviceID, machineID, pubKeyPEM string) []byte {
	di := buildOfficialDeviceInfo(
		deviceID, machineID, oauthPlatformCodeFor(lc.variant), oauthDeviceName,
		oauthDeviceBrand, upstream.IdeVersion, oauthDeviceType, oauthOSVersion, pubKeyPEM,
	)
	body := map[string]any{
		"ClientID":     upstream.ClientIDFor(lc.variant),
		"AuthCode":     lc.authCode,
		"CodeVerifier": lc.codeVerifier,
		"DeviceInfo":   di,
		"IDEVersion":   upstream.IdeVersion,
	}
	raw, _ := json.Marshal(body)
	return raw
}

// bootstrapIdentityForRetry 取授权页实际携带的 bootstrap 身份，供 20403 重试。
// 只读磁盘（loadDeviceIdentity 从不现铸）：没有身份文件、缺密钥、或与当前
// 身份完全相同（重试也没有意义）时返回 nil。
func bootstrapIdentityForRetry(lc *loginCtx) *deviceIdentity {
	if lc == nil {
		return nil
	}
	dir := strings.TrimSpace(lc.authDir)
	if dir == "" {
		dir = cachedAuthDir()
	}
	if dir == "" {
		return nil
	}
	id := loadDeviceIdentity(dir, lc.variant)
	if id == nil {
		return nil
	}
	if id.DevicePublicKey == "" || id.DevicePrivateKey == "" {
		return nil
	}
	if id.DeviceID == lc.deviceID && id.MachineID == lc.machineID {
		return nil
	}
	return id
}

// exchangeCNAuthCode 执行 CN AuthCode → token 交换，并在 20403 时用 bootstrap
// 身份重试一次。重试成功会改写 lc.deviceID/lc.machineID，返回结果里的密钥对
// 也是重试实际使用的那一对。
func exchangeCNAuthCode(lc *loginCtx, loginHost, pubKeyPEM, privKeyPEM string) (*cnAuthCodeExchangeResult, error) {
	urls := authCodeExchangeURLsCN(loginHost)
	raw, err := exchangeTokenCandidates(urls, cnAuthCodeTokenBody(lc, lc.deviceID, lc.machineID, pubKeyPEM))
	if err == nil {
		return &cnAuthCodeExchangeResult{Raw: raw, DevicePublicKey: pubKeyPEM, DevicePrivateKey: privKeyPEM}, nil
	}
	if !isTokenDeviceMismatch(err) {
		return nil, err
	}
	id := bootstrapIdentityForRetry(lc)
	if id == nil {
		log.Printf("trae login: ExchangeToken 20403 (Token device not match) and no distinct bootstrap identity on disk — cannot retry (deviceId=%s machineId=%s)",
			lc.deviceID, lc.machineID)
		return nil, err
	}
	log.Printf("trae login: ExchangeToken 20403 (Token device not match) with per-account device (deviceId=%s machineId=%s); retrying once with the bootstrap login identity the authorization page carried (deviceId=%s machineId=%s)",
		lc.deviceID, lc.machineID, id.DeviceID, id.MachineID)
	raw, retryErr := exchangeTokenCandidates(urls, cnAuthCodeTokenBody(lc, id.DeviceID, id.MachineID, id.DevicePublicKey))
	if retryErr != nil {
		log.Printf("trae login: 20403 bootstrap-identity retry failed: %v", retryErr)
		return nil, retryErr
	}
	log.Printf("trae login: 20403 bootstrap-identity retry succeeded — this account's chain is bound to the bootstrap device (deviceId=%s machineId=%s); credential will carry that identity", id.DeviceID, id.MachineID)
	lc.deviceID, lc.machineID = id.DeviceID, id.MachineID
	lc.devicePublicKey, lc.devicePrivateKey = id.DevicePublicKey, id.DevicePrivateKey
	return &cnAuthCodeExchangeResult{Raw: raw, DevicePublicKey: id.DevicePublicKey, DevicePrivateKey: id.DevicePrivateKey}, nil
}
