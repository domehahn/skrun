// Package gate is skrun's client for skgate's runtime API: consume an execution authorization (atomically, before anything runs), re-check a
// decision during a long run, and report the receipt afterwards. Every answer that matters is a signed envelope verified against the configured
// skgate key set; an unreachable, unauthenticated, malformed, stale or unsigned answer refuses the run (fail closed).
package gate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/domehahn/skrun/internal/policy"
)

// Skew is the clock difference between skgate and this host that signed timestamps may show.
const Skew = 60 * time.Second

// Client talks to skgate.
type Client struct {
	BaseURL string
	Token   string
	Keys    policy.KeySet
	HTTP    *http.Client
	Now     func() time.Time
	// Retries is the number of attempts for a consume call that fails on the transport or with 502/503/504 (default 3). All attempts carry the
	// same attempt id, so skgate counts them as one use.
	Retries int
	// Backoff is the wait before the first retry, doubled each time (default 200ms).
	Backoff time.Duration
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) base() (*url.URL, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid skgate url %q", c.BaseURL)
	}
	if u.Scheme != "https" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if u.Scheme != "http" || !(host == "localhost" || (ip != nil && ip.IsLoopback())) {
			return nil, errors.New("skgate url must be https (http is only allowed to loopback)")
		}
	}
	if c.Token == "" {
		return nil, errors.New("a skgate bearer token is required")
	}
	if c.Keys.Empty() {
		return nil, errors.New("no trusted skgate key configured: skgate's answers cannot be verified")
	}
	return u, nil
}

func (c *Client) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

type httpResult struct {
	status int
	body   []byte
}

func (c *Client) do(ctx context.Context, method string, u *url.URL, body any) (httpResult, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return httpResult{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return httpResult{}, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return httpResult{}, err
	}
	return httpResult{resp.StatusCode, b}, nil
}

func apiError(r httpResult) string {
	var e struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if json.Unmarshal(r.body, &e) == nil && e.Error.Code != "" {
		return fmt.Sprintf("%s: %s", e.Error.Code, e.Error.Message)
	}
	return fmt.Sprintf("HTTP %d", r.status)
}

// Consumption is the verified result of consuming an authorization.
type Consumption struct {
	UseNumber int
	MaxUses   int
	Replay    bool
}

// RefusedError is skgate's definitive "no": the authorization is spent, expired, revoked, bound to another run, ... Nothing is retried.
type RefusedError struct {
	Status int
	Detail string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("skgate refused the execution authorization (%s)", e.Detail)
}

// Consume uses one run attempt of the authorization at skgate. Call it before anything runs and run nothing unless it returns nil. attemptID
// must be unguessable and stay the same for retries of the SAME attempt (a lost response, a restarted skrun); a new attempt id is a new use.
func (c *Client) Consume(ctx context.Context, a policy.AuthorizationPayloadV1, attemptID string) (Consumption, error) {
	base, err := c.base()
	if err != nil {
		return Consumption{}, err
	}
	u := base.JoinPath("api", "v1", "execution-authorizations", a.AuthorizationID, "consume")
	body := map[string]string{"run_id": a.RunID, "attempt_id": attemptID, "artifact_digest": a.AdmissionDigest(), "environment": a.Environment}
	tries, wait := c.Retries, c.Backoff
	if tries <= 0 {
		tries = 3
	}
	if wait <= 0 {
		wait = 200 * time.Millisecond
	}
	var last error
	for i := 0; i < tries; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return Consumption{}, fmt.Errorf("consume: %w (last error: %v)", ctx.Err(), last)
			case <-time.After(wait):
			}
			wait *= 2
		}
		res, err := c.do(ctx, http.MethodPost, u, body)
		if err != nil {
			last = fmt.Errorf("skgate unreachable: %w", err)
			continue
		}
		switch {
		case res.status == http.StatusOK:
			return c.verifyConsumption(res.body, a, attemptID)
		case res.status == 502 || res.status == 503 || res.status == 504:
			last = fmt.Errorf("skgate unavailable (%s)", apiError(res))
			continue
		default:
			return Consumption{}, &RefusedError{Status: res.status, Detail: apiError(res)}
		}
	}
	return Consumption{}, fmt.Errorf("could not consume the execution authorization, refusing to run: %w", last)
}

func (c *Client) verifyConsumption(doc []byte, a policy.AuthorizationPayloadV1, attemptID string) (Consumption, error) {
	var p struct {
		SchemaVersion   string `json:"schema_version"`
		AuthorizationID string `json:"authorization_id"`
		DecisionID      string `json:"decision_id"`
		RunID           string `json:"run_id"`
		AttemptID       string `json:"attempt_id"`
		ArtifactDigest  string `json:"artifact_digest"`
		Environment     string `json:"environment"`
		UseNumber       int    `json:"use_number"`
		MaxUses         int    `json:"max_uses"`
		Replay          bool   `json:"replay"`
		ConsumedAt      string `json:"consumed_at"`
		IssuedAt        string `json:"issued_at"`
		IssuedBy        string `json:"issued_by"`
		KeyID           string `json:"key_id"`
	}
	now := c.now()
	key, err := c.Keys.VerifySigned(doc, "signed_consumption", policy.ConsumptionPayloadType, now, &p)
	if err != nil {
		return Consumption{}, fmt.Errorf("consumption proof: %w", err)
	}
	iss, terr := time.Parse(time.RFC3339, p.IssuedAt)
	switch {
	case terr != nil || iss.After(now.Add(Skew)) || now.Sub(iss) > Skew+time.Minute:
		return Consumption{}, errors.New("consumption proof is not fresh")
	case p.SchemaVersion != policy.ConsumptionSchemaV1 || (p.KeyID != "" && p.KeyID != key.KeyID):
		return Consumption{}, errors.New("consumption proof has the wrong schema or key")
	case p.AuthorizationID != a.AuthorizationID || p.DecisionID != a.DecisionID || p.RunID != a.RunID || p.AttemptID != attemptID ||
		p.ArtifactDigest != a.AdmissionDigest() || p.Environment != a.Environment:
		return Consumption{}, errors.New("consumption proof is about another authorization, run, attempt or artifact")
	case p.UseNumber < 1 || p.UseNumber > a.MaxUses || p.MaxUses != a.MaxUses:
		return Consumption{}, errors.New("consumption proof has an impossible use number")
	}
	return Consumption{UseNumber: p.UseNumber, MaxUses: p.MaxUses, Replay: p.Replay}, nil
}

// StatusResult is the verified answer to a status query.
type StatusResult struct {
	Status string
	Valid  bool
}

// Status asks skgate whether the decision is still valid. The answer is a signed envelope bound to a fresh random nonce, the decision id and a
// short validity window: it cannot be replayed from an earlier time or for another decision. Errors mean "unknown": the caller must treat them
// as not valid.
func (c *Client) Status(ctx context.Context, decisionID, artifactDigest, environment string) (StatusResult, error) {
	base, err := c.base()
	if err != nil {
		return StatusResult{}, err
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return StatusResult{}, err
	}
	nonce := hex.EncodeToString(nb)
	u := base.JoinPath("api", "v1", "decisions", decisionID, "status")
	u.RawQuery = url.Values{"nonce": {nonce}}.Encode()
	res, err := c.do(ctx, http.MethodGet, u, nil)
	if err != nil {
		return StatusResult{}, fmt.Errorf("skgate status check failed: %w", err)
	}
	if res.status != http.StatusOK && res.status != http.StatusNotFound {
		return StatusResult{}, fmt.Errorf("skgate status check failed (%s)", apiError(res))
	}
	var p struct {
		SchemaVersion  string `json:"schema_version"`
		DecisionID     string `json:"decision_id"`
		Status         string `json:"status"`
		Valid          bool   `json:"valid"`
		ArtifactDigest string `json:"artifact_digest"`
		Environment    string `json:"environment"`
		Nonce          string `json:"nonce"`
		IssuedAt       string `json:"issued_at"`
		ExpiresAt      string `json:"expires_at"`
		IssuedBy       string `json:"issued_by"`
		KeyID          string `json:"key_id"`
	}
	now := c.now()
	key, err := c.Keys.VerifySigned(res.body, "signed_status", policy.StatusPayloadType, now, &p)
	if err != nil {
		return StatusResult{}, fmt.Errorf("status answer: %w", err)
	}
	iss, e1 := time.Parse(time.RFC3339, p.IssuedAt)
	exp, e2 := time.Parse(time.RFC3339, p.ExpiresAt)
	switch {
	case p.SchemaVersion != policy.StatusSchemaV1 || (p.KeyID != "" && p.KeyID != key.KeyID):
		return StatusResult{}, errors.New("status answer has the wrong schema or key")
	case p.Nonce != nonce || p.DecisionID != decisionID:
		return StatusResult{}, errors.New("status answer is not the answer to this question (nonce or decision id differ)")
	case e1 != nil || e2 != nil || iss.After(now.Add(Skew)) || now.After(exp.Add(Skew)):
		return StatusResult{}, errors.New("status answer is stale")
	case p.Valid && (p.Status != "valid" || p.ArtifactDigest != artifactDigest || p.Environment != environment):
		return StatusResult{}, errors.New("status answer is about another artifact or environment")
	case p.Valid && res.status != http.StatusOK:
		return StatusResult{}, errors.New("status answer contradicts its HTTP status")
	}
	return StatusResult{Status: p.Status, Valid: p.Valid}, nil
}

// Complete reports the outcome of a consumed attempt (audit; the use was spent at Consume).
func (c *Client) Complete(ctx context.Context, authorizationID, attemptID, result, receiptDigest string) error {
	base, err := c.base()
	if err != nil {
		return err
	}
	res, err := c.do(ctx, http.MethodPost, base.JoinPath("api", "v1", "execution-authorizations", authorizationID, "complete"),
		map[string]string{"attempt_id": attemptID, "result": result, "receipt_digest": receiptDigest})
	if err != nil {
		return err
	}
	if res.status != http.StatusOK {
		return fmt.Errorf("skgate did not record the receipt (%s)", apiError(res))
	}
	return nil
}
