// Package scheduler 定时任务：每日签到 + token 预刷新。
// 签到成功后重新查积分，积分 > 0 的冷却账号自动解冻。
package scheduler

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/mmqz/cpa-multi-plugins/plugins/trae/auth"
	"github.com/mmqz/cpa-multi-plugins/plugins/trae/pool"
	"github.com/mmqz/cpa-multi-plugins/plugins/trae/upstream"
)

// Config 调度器依赖。
type Config struct {
	Pool         *pool.Pool
	Upstream     *upstream.Client
	CheckinHour  int           // 每日签到小时，默认 0（官方每日重置后立即抢签）
	RefreshHours []int         // token 预刷新小时，默认 [3]（整点语义保留，保活轮询已覆盖）
	RefreshSkew  time.Duration // 预刷新窗口，默认 24h
	// v0.12.81 保活：AuthLoader 返回磁盘上当前的全部凭据，每轮保活前用它
	// 对齐池子（pool.SyncToDir）。宿主重启后池子是空的，而旧实现只在 0 点
	// /3 点各跑一次整点循环 —— 这正是"重启就整天不签到、token 到期没人刷"
	// 的根因。nil 时只处理池内已有账号。
	AuthLoader func() []*auth.Auth
	// KeepAliveEvery 保活轮询间隔，默认 30m。
	KeepAliveEvery time.Duration
	// KeepAliveSkew 保活预刷新窗口，默认 6h（比每日一次的 24h 更早动手，
	// 失败也会在后续轮次重试，不会拖到第二天）。
	KeepAliveSkew time.Duration
}

// 9074（"当前参与用户太多，请稍后再试"）是官方签到活动侧的通用校验拒绝码。
// v0.12.41 反编译双版官方包（TraeCode 2.3.79946 / TraeWork 2.3.81345）定案：
// claim 的 req_source 必须与 token 的客户端产品谱系一致（1=TRAE IDE、
// 2=SOLO/TraeWork），错配即遭 9074——并非单纯名额限流（用户 09-03 在官方
// 客户端仍可正常签到可证）。客户端层已在 CheckinClaim/CheckinStatus 做
// req_source 1→2 双探测，本层退避仅作为官方真·高峰限流/瞬时故障兜底：
//   - 主循环签到时刻默认 0 点（defaultCheckinHour=0，官方按自然日重置）；
//   - v0.12.33 起当日内指数退避自动重试；v0.12.39 起改为前密后疏——
//     1m→2m→4m→8m→16m→32m→64m→2h（封顶），当日最多 maxCheckinRetries 次；
//   - 出现一轮无 9074 或跨天即复位。
//
// v0.12.65: 签到设备号对齐 Coding2API 定稿观测——x-device-id 必须是每次
// 全新生成的 16 位随机数字串（登录 hex32/machineId 实测必败 9074；复用同号
// 可疑诱发）；claim code:0 存在幂等假成功（当日已签账号任何 device_id 都回
// code:0），回查 checked_in 未翻转视同失败，纳入当日退避换号重试。
const (
	baseCheckinRetry     = 1 * time.Minute
	maxCheckinRetryDelay = 2 * time.Hour
	maxCheckinRetries    = 10
)

// Scheduler 调度器。
type Scheduler struct {
	cfg Config

	runMu sync.Mutex // 串行化 RunCheckinNow（每日主循环 / 重试定时器可并发进入）

	retryMu      sync.Mutex  // 保护以下重试状态
	retryTimer   *time.Timer // 待触发的 9074 重试定时器
	retryAttempt int         // 当日已重试次数
	retryDay     int         // 上次调度时的 YearDay，跨天复位

	// v0.12.81 keep-alive state.
	keepMu         sync.Mutex                 // 保护 lastCheckinDay
	lastCheckinDay int                        // 最近一次触发签到的 YearDay（0 = 本次进程尚未签）
	refreshMu      sync.Mutex                 // 保护 refreshFail
	refreshFail    map[string]*refreshBackoff // uid → 失败退避
}

// refreshBackoff 单个账号刷新失败的退避状态（内存态，进程重启清零）。
type refreshBackoff struct {
	fails int
	next  time.Time
}

const (
	defaultKeepAliveEvery = 30 * time.Minute
	defaultKeepAliveSkew  = 6 * time.Hour
	// keepAliveRetryBase / keepAliveRetryMax：刷新失败后的重试退避
	// 30m → 1h → 2h → 4h（封顶 6h），避免网络抖动时每轮都打上游。
	keepAliveRetryBase = defaultKeepAliveEvery
	keepAliveRetryMax  = 6 * time.Hour
)

// New 构建。
func New(cfg Config) *Scheduler {
	if cfg.CheckinHour < 0 {
		cfg.CheckinHour = 0
	}
	if len(cfg.RefreshHours) == 0 {
		cfg.RefreshHours = []int{3}
	}
	if cfg.RefreshSkew <= 0 {
		cfg.RefreshSkew = 24 * time.Hour
	}
	if cfg.KeepAliveEvery <= 0 {
		cfg.KeepAliveEvery = defaultKeepAliveEvery
	}
	if cfg.KeepAliveSkew <= 0 {
		cfg.KeepAliveSkew = defaultKeepAliveSkew
	}
	return &Scheduler{cfg: cfg, refreshFail: map[string]*refreshBackoff{}}
}

// nextFire 返回 now 之后最近的一个整点触发时间；hours 为本地小时（0-23）。
func nextFire(now time.Time, hours []int) time.Time {
	var earliest time.Time
	for _, h := range hours {
		t := time.Date(now.Year(), now.Month(), now.Day(), h, 0, 0, 0, now.Location())
		if !t.After(now) {
			t = t.Add(24 * time.Hour)
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	return earliest
}

// Run 保活主循环，阻塞直到 ctx 取消。
//
// v0.12.81: 旧的整点循环只在 0 点（签到）和 3 点（刷新）各触发一次 ——
// 进程在这两个时刻之后才启动（升级/重启/崩溃恢复都很常见）就整天不干活，
// 池子还是空的。现在改成：
//   - 启动立刻补跑一轮（补上错过的签到窗口 + 立刻刷新临期 token）；
//   - 之后每 KeepAliveEvery（默认 30m）轮询：对齐池子 → 刷新临期 token →
//     当日签到没做过就补做。
func (s *Scheduler) Run(ctx context.Context) {
	s.RunKeepAlive()
	// 宿主重启后 AuthDir 要等它第一条 auth.parse/auth.refresh RPC 才拿得到，
	// 通常几秒内就有；这段时间用 20s 的快速补扫把池子尽快填上，最多补 6 次
	// （2 分钟），之后交给 30m 的常规轮询。
	go s.warmUp(ctx)
	ticker := time.NewTicker(s.cfg.KeepAliveEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.RunKeepAlive()
		}
	}
}

// warmUp 在启动后短暂加密轮询，直到池子不再是空的。
func (s *Scheduler) warmUp(ctx context.Context) {
	for i := 0; i < 6; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
		if !s.poolEmpty() {
			return
		}
		s.RunKeepAlive()
	}
}

// poolEmpty 报告池子里是否还没有任何账号。
func (s *Scheduler) poolEmpty() bool {
	return s.cfg.Pool == nil || len(s.cfg.Pool.List()) == 0
}

// RunKeepAlive 一轮保活：同步池子 → 刷新临期 token → 补做当日签到。
func (s *Scheduler) RunKeepAlive() {
	s.syncPoolFromDisk()
	s.refreshDueAccounts()
	s.maybeRunDailyCheckin()
}

// syncPoolFromDisk 用磁盘上的凭据对齐池子（新账号加入、消失的剔除）。
// 加载失败或还不知道 AuthDir 时保持池子不变 —— 绝不能因为一次扫描失败
// 就把账号清空。
func (s *Scheduler) syncPoolFromDisk() {
	if s.cfg.AuthLoader == nil || s.cfg.Pool == nil {
		return
	}
	if auths := s.cfg.AuthLoader(); len(auths) > 0 {
		s.cfg.Pool.SyncToDir(auths)
	}
}

// refreshDueAccounts 刷新所有在 KeepAliveSkew 内到期的 token。
// 失败按账号退避重试；session 已死的账号禁用（与 RunRefreshNow 一致）。
func (s *Scheduler) refreshDueAccounts() {
	if s.cfg.Pool == nil || s.cfg.Upstream == nil {
		return
	}
	now := time.Now()
	for _, st := range s.cfg.Pool.List() {
		if st.Disabled {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.RefreshTokenValue() == "" {
			continue
		}
		if !a.NeedsRefresh(s.cfg.KeepAliveSkew) {
			continue
		}
		if !s.refreshAllowed(st.UID, now) {
			continue
		}
		if err := s.cfg.Upstream.RefreshToken(a); err != nil {
			log.Printf("keepalive refresh %s: %v", st.UID, err)
			var ue *upstream.Error
			if errors.As(err, &ue) && ue.Kind == upstream.ErrSessionDead {
				s.cfg.Pool.Disable(st.UID, "session dead")
				continue
			}
			s.noteRefreshFailure(st.UID, now)
			continue
		}
		s.noteRefreshSuccess(st.UID)
		if err := a.SaveAtomic(); err != nil {
			log.Printf("keepalive refresh %s save: %v", st.UID, err)
		}
		log.Printf("keepalive refresh %s: ok", st.UID)
	}
}

// refreshAllowed 报告该账号现在是否允许发起刷新（失败退避未到点则跳过）。
func (s *Scheduler) refreshAllowed(uid string, now time.Time) bool {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if b, ok := s.refreshFail[uid]; ok && now.Before(b.next) {
		return false
	}
	return true
}

// noteRefreshFailure 记录一次刷新失败并按指数退避安排下次尝试。
func (s *Scheduler) noteRefreshFailure(uid string, now time.Time) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if s.refreshFail == nil {
		s.refreshFail = map[string]*refreshBackoff{}
	}
	b := s.refreshFail[uid]
	if b == nil {
		b = &refreshBackoff{}
		s.refreshFail[uid] = b
	}
	b.fails++
	b.next = now.Add(keepAliveRetryDelay(b.fails))
}

// noteRefreshSuccess 清掉该账号的失败退避。
func (s *Scheduler) noteRefreshSuccess(uid string) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	delete(s.refreshFail, uid)
}

// keepAliveRetryDelay 返回第 fails 次失败后的退避：30m 起翻倍，6h 封顶。
func keepAliveRetryDelay(fails int) time.Duration {
	if fails < 1 {
		fails = 1
	}
	d := keepAliveRetryBase
	for i := 1; i < fails && d < keepAliveRetryMax; i++ {
		d *= 2
	}
	if d > keepAliveRetryMax {
		d = keepAliveRetryMax
	}
	return d
}

// checkinDue 报告现在是否应该补做当日签到：已过签到时刻且今天还没做过。
func checkinDue(now time.Time, hour, lastDay int) bool {
	return now.Hour() >= hour && lastDay != now.YearDay()
}

// maybeRunDailyCheckin 当日签到补做。先占位再执行，避免并发的两轮保活
// 重复签到（RunCheckinNow 内部还有 runMu，但占位能让下一轮立即跳过）。
func (s *Scheduler) maybeRunDailyCheckin() {
	// 池子还是空的（宿主尚未给出 AuthDir / 首轮扫描没命中）时不要把今天
	// 记成"已签到" —— 否则要等到明天才会真正签到。
	if s.cfg.Pool == nil || len(s.cfg.Pool.List()) == 0 {
		return
	}
	now := time.Now()
	s.keepMu.Lock()
	due := checkinDue(now, s.cfg.CheckinHour, s.lastCheckinDay)
	if due {
		s.lastCheckinDay = now.YearDay()
	}
	s.keepMu.Unlock()
	if !due {
		return
	}
	log.Printf("checkin: catch-up run for %s (daily hour=%02d, plugin was started/restarted later)", now.Format("2006-01-02"), s.cfg.CheckinHour)
	s.RunCheckinNow()
}

func contains(hours []int, h int) bool {
	for _, v := range hours {
		if v == h {
			return true
		}
	}
	return false
}

// RunCheckinNow 立即对所有账号执行签到 + 积分刷新 + 解冻。
// 冷却中的账号也参与（签到就是为了解冻它们）；禁用的跳过。
func (s *Scheduler) RunCheckinNow() {
	// v0.12.33: 每日主循环与 9074 重试定时器可能并发进入；串行化避免重复签到请求。
	s.runMu.Lock()
	defer s.runMu.Unlock()

	rateLimited := 0
	for _, st := range s.cfg.Pool.List() {
		if st.Disabled {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.RefreshTokenValue() == "" {
			continue
		}
		// v0.12.38: 签到前保鲜——宿主对 trae 无主动刷新调度（无 RefreshLead/
		// refresh_interval 元数据，CLIProxyAPI auto_refresh_loop 只调度内置
		// provider），池内 token 过期时签到必撞会话类错误。过期即刷新并落盘。
		if refreshed, err := s.cfg.Upstream.RefreshTokenIfNeeded(a, 0); err != nil {
			log.Printf("checkin %s: pre-flight refresh failed: %v", st.UID, err)
		} else if refreshed {
			if err := a.SaveAtomic(); err != nil {
				log.Printf("checkin %s: refresh save: %v", st.UID, err)
			}
		}
		// 签到（status → 未签到则 claim）
		// 对齐 cockpit-tools workbuddy_auto_checkin.rs 指数退避策略。
		// v0.12.28: CheckinStatus/CheckinClaim 现在在上游业务码非零时返回
		// *upstream.Error（9074 限流 → BizCode=9074，其余 → 会话失效），
		// 与上游 trae_account_token_injection.rs 的 code!=0 报错语义一致；
		// 未签到状态不再被静默吞掉。
		// v0.12.65: 本轮 attempt 生成一个全新签到设备号，贯穿 status→claim→回查
		// （随机 16 位数字串实测可领、登录 hex32 必败 9074，见 upstream.NewCheckinDeviceID）。
		// v0.12.73: 账号稳定签到设备号（upstream.CheckinDeviceFor —— 与绑定续期
		// DeviceInfo 同一身份；9074 根因是 token 未绑设备而非设备号形状），
		// 持续 9074 时由 rotateCheckinDevice 轮换（trae-checkin 模型）。
		did := upstream.CheckinDeviceFor(a)
		status, err := s.cfg.Upstream.CheckinStatus(a, did)
		if err != nil {
			if isBizRateLimit(err) {
				rateLimited++
				log.Printf("checkin %s: rate-limited (9074), will auto-retry today", st.UID)
			} else {
				log.Printf("checkin status %s: %v", st.UID, err)
			}
			status = nil
		} else if !status.CheckedIn && !status.DidCheckedIn && status.Enable {
			// v0.12.32: 官方 claim 需要 x-device-id；缺失时服务端可能
			// code=0 但静默不入账（FINDINGS §四/§五）。v0.12.43 曾对无
			// deviceId 账号硬性跳过 claim；v0.12.65 起设备号改为每轮全新
			// 生成的 16 位随机数字串（不再依赖登录身份，跳过分支移除），
			// claim 恒可发起，成功与否由下方回查确认（幂等假成功陷阱见
			// upstream.NewCheckinDeviceID 证据矩阵）。
			if claim, err := s.cfg.Upstream.CheckinClaim(a, did); err != nil {
				if isBizRateLimit(err) {
					rateLimited++
					log.Printf("checkin %s: claim rate-limited (9074), will auto-retry today", st.UID)
				} else {
					log.Printf("checkin claim %s: %v", st.UID, err)
				}
			} else {
				// v0.12.40: credits 语义修正——status.credits 是"签到可领奖励"
				// （官方卡片 "Daily check-in: {credits} credits"），签到后不会增长，
				// 旧的"签到后-签到前"差值算法作废。入账证据优先取 claim 响应
				// 携带的数额，缺省回退签到前奖励配置（基础 + 加码）。
				awarded := status.Credits + status.ExtraCredits
				if claim.ClaimCredits != nil {
					awarded = *claim.ClaimCredits
				}
				after, stErr := s.cfg.Upstream.CheckinStatus(a, did)
				switch {
				case stErr != nil:
					log.Printf("checkin %s: claimed +%d, recheck failed: %v — will retry today", st.UID, awarded, stErr)
					rateLimited++
				case after.CheckedIn || after.DidCheckedIn:
					log.Printf("checkin %s: ok +%d (reward was %d+%d)", st.UID, awarded, status.Credits, status.ExtraCredits)
					status = after
				default:
					log.Printf("checkin %s: claim code=0 but recheck did not confirm check-in (credits %d -> %d) — will retry today", st.UID, status.Credits, after.Credits)
					rateLimited++
				}
			}
		} else if status.CheckedIn || status.DidCheckedIn {
			log.Printf("checkin %s: already checked in (reward %d)", st.UID, status.Credits)
		}
		// 查积分 + 解冻
		// 对齐 cockpit-tools apply_usage_response：按 pack 优先级选最高 pack。
		// v0.12.28: 套餐剩余改为上游用量模型（basic_usage_limit-amount /
		// fast-request 可用次数），credits_limit 字段在 v2 API 中不存在，
		// 读它永远是 0（"签到 150 积分一刷新就归零"的显示层根因）。
		// 池子积分 = 套餐剩余（未知则 0）+ 签到钱包。
		usage, err := s.cfg.Upstream.UserEntUsage(a)
		if err != nil {
			log.Printf("ent-usage %s: %v", st.UID, err)
			continue
		}
		// SOLO CN 永远是 CN
		remain, known := upstream.PackListRemain(usage.UserEntitlementPackList, true)
		// v0.12.40: credits 语义修正——它是签到奖励配置而非可花余额，
		// 不再计入池子评分（旧 wallet 叠加源于同一误读）。
		s.cfg.Pool.ReenableIfCredits(st.UID, remain)
		// v0.12.66: pack 余额明确归零 → 主动冷却到次日 0 点。原逻辑只在
		// remain>0 时解冻，归零后账号仍 healthy，会被继续选中直到撞挂。
		if known && remain == 0 {
			s.cfg.Pool.Cooldown(st.UID, pool.CoolPlan,
				pool.UntilNextMidnight(),
				"credits exhausted (check-in scan: 0) — resumes at local midnight")
		}
	}

	// v0.12.33: 本轮有 9074 → 当日指数退避自动重试；无 9074 → 复位并撤销挂起定时器。
	s.scheduleCheckinRetry(rateLimited)
}

// rotateCheckinDevice 9074 持续时的签到设备号轮换（trae-checkin 模型：
// 被过度使用的 device_id 会持续 9074，换号拉开间隔即解）。轮换即落盘，
// 下次绑定续期以上传 DeviceInfo.DeviceID 的方式重绑新号。
func (s *Scheduler) rotateCheckinDevice(uid string, a *auth.Auth) {
	if !upstream.RotateCheckinDevice(a) {
		return
	}
	if err := a.SaveAtomic(); err != nil {
		log.Printf("checkin %s: rotated checkin device but save failed: %v", uid, err)
		return
	}
	log.Printf("checkin %s: rotated checkin device id after 9074", uid)
}

// checkinRetryDelay 返回第 attempt 次重试的退避时长：10m 起指数翻倍，2h 封顶。
// attempt 很大时位移动溢出为负，统一归到封顶值。
func checkinRetryDelay(attempt int) time.Duration {
	d := baseCheckinRetry << uint(attempt)
	if d <= 0 || d > maxCheckinRetryDelay {
		return maxCheckinRetryDelay
	}
	return d
}

// scheduleCheckinRetry 依据本轮 9074 账号数安排当日自动重试。
// rateLimited==0：复位计数并撤销挂起的重试（本轮全部成功或已签）。
// 当日预算（maxCheckinRetries）用尽：放弃，等次日主循环再试。
func (s *Scheduler) scheduleCheckinRetry(rateLimited int) {
	s.retryMu.Lock()
	defer s.retryMu.Unlock()
	if rateLimited == 0 {
		s.retryAttempt = 0
		if s.retryTimer != nil {
			s.retryTimer.Stop()
			s.retryTimer = nil
		}
		return
	}
	if yday := time.Now().YearDay(); s.retryDay != yday {
		s.retryDay = yday
		s.retryAttempt = 0
	}
	if s.retryAttempt >= maxCheckinRetries {
		log.Printf("checkin: %d account(s) still rate-limited (9074), daily retry budget exhausted; next try at daily checkin hour", rateLimited)
		return
	}
	delay := checkinRetryDelay(s.retryAttempt)
	s.retryAttempt++
	if s.retryTimer != nil {
		s.retryTimer.Stop()
	}
	log.Printf("checkin: %d account(s) rate-limited (9074), auto-retry in %s (attempt %d/%d)", rateLimited, delay, s.retryAttempt, maxCheckinRetries)
	s.retryTimer = time.AfterFunc(delay, s.RunCheckinNow)
}

// NotifyCheckinRateLimited 供手动签到路径（management）复用：手动 claim/status
// 撞上 9074 时，同样进入当日退避重试节奏，无需用户反复手点。
func (s *Scheduler) NotifyCheckinRateLimited() {
	s.scheduleCheckinRetry(1)
}

// isBizRateLimit 报告 err 是否为上游 9074 业务限流（签到重试语义）。
func isBizRateLimit(err error) bool {
	var ue *upstream.Error
	if errors.As(err, &ue) {
		return upstream.IsRateLimit9074(ue.BizCode)
	}
	return false
}

// RunRefreshNow 立即对所有账号刷新 token；session 失效的自动禁用。
func (s *Scheduler) RunRefreshNow() {
	for _, st := range s.cfg.Pool.List() {
		if st.Disabled {
			continue
		}
		a := s.cfg.Pool.AuthByUID(st.UID)
		if a == nil || a.RefreshTokenValue() == "" {
			continue
		}
		if !a.NeedsRefresh(s.cfg.RefreshSkew) {
			continue
		}
		if err := s.cfg.Upstream.RefreshToken(a); err != nil {
			log.Printf("refresh %s: %v", st.UID, err)
			var ue *upstream.Error
			if errors.As(err, &ue) && ue.Kind == upstream.ErrSessionDead {
				s.cfg.Pool.Disable(st.UID, "session dead")
			}
			continue
		}
		if err := a.SaveAtomic(); err != nil {
			log.Printf("refresh %s save: %v", st.UID, err)
		}
	}
}
