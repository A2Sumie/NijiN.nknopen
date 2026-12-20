// Package cloud implements the camera tool's online protocol: account
// authorisation, the "good known data" (KGD) fetch, firmware download, EULA
// handling and telemetry.
//
// The protocol is fully implemented and tested offline, and is **disabled by
// default** (see README "上云准备但暂不上云"). Nothing in this package contacts
// a network unless the cloud switch is turned on; the switch is a single
// configuration entry (or --cloud on the command line).
//
// Shapes come from the recorded capture.
package cloud

import (
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"nknopen/internal/etext"
)

// Endpoints of the service. The host is not shipped in source: provide it at
// run time (config cloud.endpoint, or environment NKNOPEN_CLOUD_ENDPOINT).
// Empty means the cloud surface is not configured and refuses to send.
var BaseURL = os.Getenv("NKNOPEN_CLOUD_ENDPOINT")

// Endpoint paths (recorded, relative to BaseURL).
var Endpoints = map[string]string{
	"server_time": "tss/server_time.php?etext=",
	"register":    "tss/register_form.php?etext=",
	"account":     "tss/account_info.php?etext=",
	"update":      "tss/update.php?action=GetUpdate&etext=",
	"backend":     "tss/NKNBackend.php?etext=",
}

// Body templates (recorded format strings).
const (
	TmplLogin     = "acc_login=%s&acc_password=%s&t_sign=%d"
	TmplBackend   = "acc_login=%s&acc_password=%s&action=%s&t_sign=%d&%s"
	TmplTelemetry = "UsbVid=%0.4x&UsbPid=%0.4x&_SQ00=%s&_SQ01=%s&_SQ02=%s&Param00=%s&Param01=%s&Param02=%s&Param03=%s"
	TmplDevReport = "UsbVid=%0.4x&UsbPid=%0.4x&_DevRptModel=%s&_DevRptFwVer=%s&_UUID=%s&_SQ00=%s"
	TmplCDSD      = "UsbVid=%0.4x&UsbPid=%0.4x&_CDSD=%s&_SQ00=%s&_SQ01=%s"
)

// Token is one opaque short code used by the service side.
type Token struct {
	Code string
	VA   string
	Use  string
}

// Tokens are the recorded opaque short-code family.
var Tokens = map[string]Token{
	"action_kgd":     {Code: "2hR6", VA: "0x4b64e0/0x4b69fc/0x4b6e24", Use: "KGD 三流分发器首参"},
	"action_fetch":   {Code: "Hu8I4", VA: "0x4a4e70", Use: "取数流主流程分发器首参"},
	"action_triplet": {Code: "yc9EJ", VA: "0x4a4558", Use: "三胞胎分发器首参"},
	"p0_camdata":     {Code: "7WsP", VA: "0x4b64d0", Use: "Param00 类型码：Camera Data"},
	"p0_cameep":      {Code: "liHX", VA: "0x4b69ec", Use: "Param00 类型码：Camera EEPROM"},
	"p0_digdata":     {Code: "kz63", VA: "0x4b6e14", Use: "Param00 类型码：Digital Data"},
	"factory_a":      {Code: "IrYt", VA: "0x4b56c8", Use: "Factory Reset 族参数码"},
	"factory_b":      {Code: "JrqX", VA: "0x4b56d8", Use: "Factory Reset 族参数码"},
}

// ErrDisabled is returned by every network call while the cloud switch is off.
var ErrDisabled = errors.New("cloud: 已关闭（上云准备就绪但默认不上云；用 --cloud 或配置 cloud.enabled 打开）")

// ErrNoEndpoint is returned when no service endpoint is configured.
var ErrNoEndpoint = errors.New("cloud: 端点未配置（cloud.endpoint 或 NKNOPEN_CLOUD_ENDPOINT）")

// Config carries the cloud switch and request identity values.
type Config struct {
	Enabled  bool
	Login    string
	Password string
	VID      uint16
	PID      uint16
	SQ0      string // serial-derived identity slot
	SQ1      string // model slot
	SQ2      string // firmware slot
	UUID     string
}

// DefaultConfig returns the shipping configuration: cloud off.
func DefaultConfig() Config {
	return Config{Enabled: false, VID: 0x04b0, PID: 0x0451}
}

// Client talks to the service. A nil HTTP client is used in dry-run mode.
type Client struct {
	Cfg    Config
	HTTP   *http.Client
	DryRun bool // build requests but never send them (used by self-test)
}

// NewClient builds a client; network access is only attempted when Enabled.
func NewClient(cfg Config) *Client {
	return &Client{Cfg: cfg, HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// TSign is the transaction nonce: a random value 0 <= v < 10^6 (recorded: not
// a timestamp).
func TSign() int {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	return r.Intn(1000000)
}

// BodyLogin renders the login body.
func BodyLogin(login, password string, tSign int) string {
	return fmt.Sprintf(TmplLogin, login, password, tSign)
}

// BodyBackend renders the backend body with an action and extra fields.
func BodyBackend(login, password, action string, tSign int, extra string) string {
	return fmt.Sprintf(TmplBackend, login, password, action, tSign, extra)
}

// Identity is the nine-slot identity block of the T1 template.
type Identity struct {
	VID, PID uint16
	SQ0      string
	SQ1      string
	SQ2      string
	P0       string
	P1       string
	P2       string
	P3       string
}

// BodyT1 renders the nine-slot T1 template (recorded).
func BodyT1(id Identity) string {
	return fmt.Sprintf(TmplTelemetry, id.VID, id.PID, id.SQ0, id.SQ1, id.SQ2,
		id.P0, id.P1, id.P2, id.P3)
}

// BodyKGD builds the KGD request body (backend template wrapping T1).
func BodyKGD(cfg Config, p0 string, tSign int) string {
	id := Identity{VID: cfg.VID, PID: cfg.PID, SQ0: cfg.SQ0, SQ1: cfg.SQ1, SQ2: cfg.SQ2, P0: p0}
	return BodyBackend(cfg.Login, cfg.Password, Tokens["action_kgd"].Code, tSign, BodyT1(id))
}

// BodyFetch builds the plain fetch request body (token Hu8I4).
func BodyFetch(cfg Config, p0 string, tSign int) string {
	id := Identity{VID: cfg.VID, PID: cfg.PID, SQ0: cfg.SQ0, SQ1: cfg.SQ1, SQ2: cfg.SQ2, P0: p0}
	return BodyBackend(cfg.Login, cfg.Password, Tokens["action_fetch"].Code, tSign, BodyT1(id))
}

// BodyDevReport renders the device-report (telemetry) body.
func BodyDevReport(cfg Config, model, fwVer string) string {
	return fmt.Sprintf(TmplDevReport, cfg.VID, cfg.PID, model, fwVer, cfg.UUID, cfg.SQ0)
}

// BodyCDSD renders the CDSD telemetry body.
func BodyCDSD(cfg Config, cdsd string) string {
	return fmt.Sprintf(TmplCDSD, cfg.VID, cfg.PID, cdsd, cfg.SQ0, cfg.SQ1)
}

// URL builds the request URL for an endpoint. The etext value is already
// URL-escaped by the encoder and must not be escaped again. Returns
// ErrNoEndpoint when no service endpoint is configured.
func URL(endpoint, etextValue string) (string, error) {
	if BaseURL == "" {
		return "", ErrNoEndpoint
	}
	return BaseURL + Endpoints[endpoint] + etextValue, nil
}

// Request is a fully prepared (but not yet sent) cloud request.
type Request struct {
	Endpoint string
	Body     string
	Etext    string
	URL      string
}

// Prepare encodes a body into a request without sending anything.
func (c *Client) Prepare(endpoint, body string) (Request, error) {
	e, err := etext.Encode([]byte(body))
	if err != nil {
		return Request{}, err
	}
	u, _ := URL(endpoint, e) // empty when no endpoint is configured; Do refuses then
	return Request{Endpoint: endpoint, Body: body, Etext: e, URL: u}, nil
}

// Do sends a prepared request. Refuses to run while the switch is off.
func (c *Client) Do(req Request) (Response, error) {
	if !c.Cfg.Enabled {
		return Response{}, ErrDisabled
	}
	if c.DryRun {
		return Response{DryRun: true, Request: req}, nil
	}
	if req.URL == "" {
		return Response{}, ErrNoEndpoint
	}
	httpReq, err := http.NewRequest(http.MethodGet, req.URL, nil)
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("User-Agent", "nknopen/1.0")
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	buf := make([]byte, 1<<20)
	n, _ := resp.Body.Read(buf)
	raw := buf[:n]
	out := ParseResponse(raw)
	out.Request = req
	out.Status = resp.StatusCode
	return out, nil
}

// ---------------- response parsing ----------------

// ErrorRecord is one decoded error-log entry from a server payload.
type ErrorRecord struct {
	Type    string
	Seq     int
	Code    string
	Detail  string
	HasTime bool
	Raw     string
}

// BlockChunk is one record chunk mapped onto the data-block write/read-back
// pair (0xfdb2 / 0xfeb2).
type BlockChunk struct {
	Record int
	Bytes  int
	Write  struct {
		Opcode uint16
		Stack  []uint32
	}
	Verify struct {
		Opcode uint16
		Stack  []uint32
	}
}

// Response is the parsed result of one cloud call.
type Response struct {
	Request Request
	Status  int
	DryRun  bool

	Envelope *etext.Envelope
	Payload  []byte
	Records  []map[string]any
	Errors   []ErrorRecord
	Vectors  []StatusVector
	Blocks   []BlockChunk
	Sections SectionScan
}

// StatusVector is the eight-channel status vector of the error panel.
type StatusVector struct {
	Nums  string
	Flags []string
}

// SectionScan reports known and unknown section names in a payload.
type SectionScan struct {
	KnownFound  []string
	UnknownLike []string
	Verdict     string
}

// KnownSections is the section-name table (extend as real captures arrive).
var KnownSections = map[string]bool{"sErrorLog": true}

var (
	reErrorRecord = regexp.MustCompile(`(\w+(?: \w+)?) Err (\d{2}): 0(\w+)`)
	reDetail      = regexp.MustCompile(`Detail:\s*([^\r\n]*)`)
	reVecNums     = regexp.MustCompile(`(\d(, \d){7})\s*$`)
	reVecFlags    = regexp.MustCompile(`^(no error|error exists)(\|(no error|error exists)){7}$`)
	reSectionName = regexp.MustCompile(`\bs[A-Z][A-Za-z0-9]{2,19}\b`)
)

// parseStatusVectors extracts the eight-channel status vectors of the error
// panel: "<d, d, ...8>" + 0x86 field separator + "no error|error exists" x8.
// The 0x86 separator is handled byte-wise on purpose: it is not a valid UTF-8
// rune and a regexp over runes would silently miss it.
func parseStatusVectors(body string) []StatusVector {
	out := []StatusVector{}
	cells := strings.Split(body, "\x86")
	for i := 0; i+1 < len(cells); i++ {
		nums := cells[i]
		if j := strings.LastIndexAny(nums, "\r\n"); j >= 0 {
			nums = nums[j+1:]
		}
		nums = strings.TrimSpace(nums)
		flags := cells[i+1]
		if j := strings.IndexAny(flags, "\r\n"); j >= 0 {
			flags = flags[:j]
		}
		flags = strings.TrimSpace(flags)
		if m := reVecNums.FindStringSubmatch(nums); m != nil && reVecFlags.MatchString(flags) {
			out = append(out, StatusVector{Nums: m[1], Flags: strings.Split(flags, "|")})
		}
	}
	return out
}

// ParseResponse decodes a server payload (envelope or plain text) into records,
// error entries, status vectors and data-block chunks. The slicing rules are
// the recorded ones: 61 '-' separate records, 0x86 separates fields.
func ParseResponse(raw []byte) Response {
	out := Response{Payload: raw}
	text := strings.TrimRight(string(raw), "\r\n")
	if looksLikeEtext(text) {
		if env, err := etext.DecodeEnvelope(text); err == nil {
			out.Envelope = &env
			if env.Mode == "plain" && env.Body != nil {
				out.Payload = env.Body
			}
		}
	}
	body := string(out.Payload)

	chunks := strings.Split(body, strings.Repeat("-", 61))
	for i, ch := range chunks {
		if strings.TrimSpace(ch) == "" {
			continue
		}
		out.Records = append(out.Records, map[string]any{
			"record": i,
			"bytes":  len(ch),
			"head":   trimHead(ch, 60),
			"fields": strings.Count(ch, "\x86"),
		})
	}
	for _, ch := range chunks {
		if m := reErrorRecord.FindStringSubmatch(ch); m != nil {
			rec := ErrorRecord{Type: m[1], Seq: atoi(m[2]), Code: m[3], Raw: trimHead(ch, 120)}
			if dm := reDetail.FindStringSubmatch(ch); dm != nil {
				rec.Detail = strings.TrimSpace(dm[1])
			}
			rec.HasTime = strings.Contains(ch, "Date Time:")
			out.Errors = append(out.Errors, rec)
		}
	}
	out.Vectors = parseStatusVectors(body)
	for i, ch := range chunks {
		if strings.TrimSpace(ch) == "" {
			continue
		}
		var b BlockChunk
		b.Record = i
		b.Bytes = len(ch)
		b.Write.Opcode = 0xfdb2
		b.Write.Stack = []uint32{0, uint32(len(ch)), 0, 0, 0, 0}
		b.Verify.Opcode = 0xfeb2
		b.Verify.Stack = []uint32{0, 1, 0, 0, 0, 0}
		out.Blocks = append(out.Blocks, b)
	}
	found := []string{}
	for name := range KnownSections {
		if strings.Contains(body, name) {
			found = append(found, name)
		}
	}
	unknown := []string{}
	for _, m := range reSectionName.FindAllString(body, -1) {
		if !KnownSections[m] {
			unknown = append(unknown, m)
		}
	}
	verdict := "全命中"
	if len(found) == 0 && len(unknown) == 0 {
		verdict = "无已知节名（记录级内容归类为主）"
	} else if len(unknown) > 0 {
		verdict = "含未归类节名（VM 供给，按 name→语义 补表）"
	}
	out.Sections = SectionScan{KnownFound: found, UnknownLike: dedupe(unknown), Verdict: verdict}
	return out
}

func looksLikeEtext(s string) bool {
	if len(s) < 48 {
		return false
	}
	for _, r := range s {
		if !(r == '%' || r == '+' || r == '/' || r == '=' ||
			(r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func trimHead(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ---------------- EULA ----------------

// EULAAcceptance is the local first-run gate mirroring the original TfEULA
// dialog (accept checkbox + continue). The text is this project's own wording.
type EULAAcceptance struct {
	Accepted bool
	Version  string
}

// EULAText is the acceptance text shown before any cloud call.
const EULAText = `nknopen — 使用前须知（非 Nikon 官方软件）

1. 本程序是独立开源项目，与 Nikon 无隶属、授权或背书关系。
2. 对相机的写操作（序列号/地区/计数器/复位/Refurbish）可能导致数据丢失、
   设置清空乃至设备故障；请只在自有的、可承受风险的设备上使用。
3. 云面功能默认关闭。开启后才会访问第三方服务；请求内容与格式见 docs/CLOUD.md。
4. 本程序不分发任何 Nikon 固件；用户自备设备与数据。

勾选"我已阅读并理解"后方可继续。`

// EULAAccept records local acceptance.
func EULAAccept(version string) EULAAcceptance {
	return EULAAcceptance{Accepted: true, Version: version}
}

// ---------------- high-level cloud operations ----------------

// KGDKind identifies one of the three "good known data" streams.
type KGDKind struct {
	Name  string
	P0    string
	Token string
	Desc  string
}

// KGDStreams are the three recorded KGD flows.
var KGDStreams = []KGDKind{
	{Name: "camera_calibrations", P0: "7WsP", Token: "2hR6", Desc: "Known Good 相机校准"},
	{Name: "camera_eeprom", P0: "liHX", Token: "2hR6", Desc: "Known Good 相机 EEPROM"},
	{Name: "digital_calibrations", P0: "kz63", Token: "2hR6", Desc: "Known Good 数字校准"},
}

// KGDRequest prepares the KGD request for one stream.
func (c *Client) KGDRequest(kind KGDKind) (Request, error) {
	return c.Prepare("backend", BodyKGD(c.Cfg, kind.P0, TSign()))
}

// AccountInfo prepares the account/licence request.
func (c *Client) AccountInfo() (Request, error) {
	return c.Prepare("account", BodyLogin(c.Cfg.Login, c.Cfg.Password, TSign()))
}

// ServerTime prepares the server-time request (no etext).
func (c *Client) ServerTime() (Request, error) {
	return c.Prepare("server_time", "")
}

// UpdateCheck prepares the software update request.
func (c *Client) UpdateCheck() (Request, error) {
	return c.Prepare("update", BodyLogin(c.Cfg.Login, c.Cfg.Password, TSign()))
}

// Register prepares the login/registration request.
func (c *Client) Register() (Request, error) {
	return c.Prepare("register", BodyLogin(c.Cfg.Login, c.Cfg.Password, TSign()))
}

// Telemetry prepares the device-report telemetry request.
func (c *Client) Telemetry(model, fw string) (Request, error) {
	return c.Prepare("backend", BodyDevReport(c.Cfg, model, fw))
}

// Fetch prepares the plain fetch request (token Hu8I4).
func (c *Client) Fetch(p0 string) (Request, error) {
	return c.Prepare("backend", BodyFetch(c.Cfg, p0, TSign()))
}

// Quote renders a request for the probe log without sending it.
func (r Request) Quote() string {
	return fmt.Sprintf("POST-able GET %s\nbody: %s\netext: %dB", r.URL, r.Body, len(r.Etext))
}

// EscapeNote documents the escaping rule (used by docs generation).
const EscapeNote = "etext 输出本身是 URL 转义形态，拼 URL 时勿二次编码"

var _ = url.QueryEscape
