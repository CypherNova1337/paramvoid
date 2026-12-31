// Package scan implements the parameter-discovery algorithm: establish a
// response baseline, learn which signals are stable, then binary-narrow a
// wordlist down to the parameters the server actually reacts to, and finally
// verify each candidate individually. All network access goes through the
// adaptive client, so rate limiting and transient errors are handled below this
// layer and never abort a scan.
package scan

import (
	"context"
	"math/rand"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/CypherNova1337/paramvoid/internal/anomaly"
	"github.com/CypherNova1337/paramvoid/internal/config"
	"github.com/CypherNova1337/paramvoid/internal/finding"
	"github.com/CypherNova1337/paramvoid/internal/httpx"
	"github.com/CypherNova1337/paramvoid/internal/logx"
	"github.com/CypherNova1337/paramvoid/internal/state"
)

// Result is the set of confirmed parameters for one URL. Params is the plain
// name list (Arjun-compatible); Findings carries the same parameters enriched
// with the detection reason and a confidence tier.
type Result struct {
	URL      string
	Method   string
	Headers  map[string]string
	Params   []string
	Findings []finding.Finding
}

// Status describes the outcome of scanning one URL.
type Status string

const (
	StatusOK      Status = "ok"      // parameters were found
	StatusEmpty   Status = "empty"   // scan completed, none found
	StatusSkipped Status = "skipped" // could not scan (bad URL, unreachable, too dynamic)
)

type engine struct {
	ctx     context.Context
	client  *httpx.Client
	cfg     *config.Config
	req     httpx.Request
	factors anomaly.Factors
	// static is true when the target URL points at a static asset (.js, .css,
	// .png, robots.txt, ...). Such a file cannot have a real server-side
	// parameter, so any confirmation on it is treated as low-confidence noise.
	static bool
}

// Run scans a single request/URL and returns its confirmed parameters.
func Run(ctx context.Context, client *httpx.Client, cfg *config.Config, req httpx.Request, words []string, st *state.State) (Result, Status) {
	res := Result{URL: req.URL, Method: strings.ToUpper(req.Method), Headers: req.Headers}

	if !strings.HasPrefix(req.URL, "http") {
		logx.Bad("%s is not a valid URL", req.URL)
		return res, StatusSkipped
	}

	e := &engine{ctx: ctx, client: client, cfg: cfg, req: req, static: isStaticAsset(req.URL)}

	// Parameters already in the URL aren't hidden, and testing one replaces
	// the value the page was given, which changes the page and reads as a hit.
	words = withoutURLParams(words, req.URL)

	// --- Stability probe -------------------------------------------------
	logx.Run("Probing the target for stability")
	if _, err := client.Do(ctx, req, nil); err != nil {
		logx.Bad("Target unreachable: %v", err)
		return res, StatusSkipped
	}

	// --- Baseline & factors ---------------------------------------------
	r1, v1, err1 := e.send([]string{randName()})
	r2, v2, err2 := e.send([]string{randName()})
	if err1 != nil || err2 != nil || r1 == nil || r2 == nil {
		logx.Bad("Could not establish a baseline for %s", req.URL)
		return res, StatusSkipped
	}
	if r1.RateLimited || r2.RateLimited {
		logx.Bad("Target is rate limiting the baseline requests; try a lower --rate-limit. Skipping %s", req.URL)
		return res, StatusSkipped
	}
	e.factors = anomaly.Define(r1, v1, r2, v2)

	// Calibrate the fingerprint against junk the server does NOT recognise. A
	// known-nonexistent parameter MUST test negative, so any factor that junk trips
	// is non-discriminating and gets dropped. We probe along two axes:
	//
	//  1. NAME LENGTH - a single junk name of varying length. A reflective page
	//     echoes the name back, so its body length scales with it; uniform-length
	//     junk leaves that length factor looking stable, after which every real
	//     word of a different length is falsely confirmed (the classic "whole
	//     wordlist comes back" failure).
	//
	//  2. PARAMETER COUNT - junk *chunks* of varying size, up to the size we will
	//     actually send while narrowing. A page whose length, word count, or line
	//     count grows with the NUMBER of parameters echoed (a reflective page, or
	//     one that lists "unknown parameters: a, b, c") trips those factors on
	//     every multi-param chunk. A single-name probe can't see that - one junk
	//     name yields the same word/line count as the baseline - so without a
	//     count axis the binary search explodes to test the entire wordlist one
	//     name at a time before verification rejects each, costing ~2x the
	//     wordlist in requests to ultimately find nothing.
	for _, names := range e.calibrationProbes() {
		if e.factors.Active() == 0 {
			break
		}
		rj, vj, err := e.send(names)
		if err != nil || rj == nil || rj.RateLimited {
			continue
		}
		for { // disable EVERY factor this junk trips, not just the first
			reason := anomaly.Compare(rj, e.factors, vj)
			if reason == anomaly.None {
				break
			}
			e.factors.Disable(reason)
		}
	}
	if e.factors.Active() == 0 {
		logx.Bad("Can't distinguish real parameters from junk on %s (reflective or highly dynamic response); skipping", req.URL)
		return res, StatusSkipped
	}
	logx.Info("Analysing HTTP response for anomalies")

	// --- Heuristic extraction from the baseline body --------------------
	extracted := withoutURLParams(heuristic(r1.Body), req.URL)
	if len(extracted) > 0 {
		logx.Good("Extracted %d parameter name(s) from the response for priority testing", len(extracted))
	}

	// --- Build (or resume) the narrowing queue --------------------------
	var (
		queue      [][]string
		candidates []string
	)
	if saved := st.Get(req.URL); saved != nil && len(saved.Pending) > 0 {
		queue = saved.Pending
		candidates = append(candidates, saved.Candidates...)
		logx.Info("Resuming %s with %d pending chunk(s)", req.URL, len(queue))
	} else {
		for _, name := range extracted {
			queue = append(queue, []string{name}) // priority singletons first
		}
		queue = append(queue, chunkify(words, cfg.ChunkSize)...)
	}

	// --- Narrowing (binary search over anomalous chunks) ----------------
	logx.Run("Logicforcing the endpoint")
	prevCount := len(queue)
	const maxLevels = 64
	const falsePositiveCeiling = 100
	for level := 0; len(queue) > 0; level++ {
		if ctx.Err() != nil {
			st.SaveProgress(req.URL, res.Method, queue, candidates, true)
			return res, StatusSkipped
		}
		if level > maxLevels {
			logx.Warn("Reached narrowing depth limit; proceeding with %d candidate(s)", len(candidates))
			break
		}

		splits, singles := e.processLevel(queue)
		candidates = append(candidates, singles...)

		// If the queue grew, sanity-check that the page isn't simply dynamic.
		if len(splits) > prevCount && e.pageIsDynamic() {
			logx.ClearLine()
			logx.Bad("Target returns different content on each request; skipping %s", req.URL)
			return res, StatusEmpty
		}
		prevCount = len(splits)
		queue = splits
		st.SaveProgress(req.URL, res.Method, queue, candidates, false)
	}
	logx.ClearLine()

	// --- Verification ----------------------------------------------------
	confirmed := e.verify(dedupe(candidates))

	// Backstop against false-positive storms. A generic wordlist should never
	// yield a huge number of valid parameters on a single endpoint; if it does,
	// the target isn't distinguishing them (it echoes or accepts arbitrary input)
	// and every "hit" is noise. Discard rather than write thousands of junk rows.
	if len(confirmed) > falsePositiveCeiling {
		logx.ClearLine()
		logx.Bad("Discarding %d hits for %s - implausibly many; the target appears to accept or echo arbitrary parameters rather than reveal real ones", len(confirmed), req.URL)
		st.MarkDone(req.URL, res.Method, nil, nil)
		return res, StatusEmpty
	}

	res.Findings = confirmed
	res.Params = finding.Names(confirmed)
	st.MarkDone(req.URL, res.Method, res.Params, confirmed)

	if len(confirmed) == 0 {
		return res, StatusEmpty
	}
	return res, StatusOK
}

// send issues a request with the given parameter NAMES, assigning each a fresh
// random value, and returns the response plus the values sent (for reflection
// detection).
func (e *engine) send(names []string) (*httpx.Response, []string, error) {
	params := make(map[string]string, len(names))
	vals := make([]string, 0, len(names))
	for _, n := range names {
		v := randValue()
		params[n] = v
		vals = append(vals, v)
	}
	resp, err := e.client.Do(e.ctx, e.req, params)
	return resp, vals, err
}

// calibrationProbes returns the sequence of junk parameter sets used to prune
// non-discriminating signals: single names of varying length (to catch
// reflection that scales body length with the echoed name), followed by junk
// chunks of varying count up to the narrowing chunk size (to catch pages whose
// length/word/line counts scale with the NUMBER of parameters echoed).
func (e *engine) calibrationProbes() [][]string {
	probes := [][]string{
		{randNameLen(3)}, {randNameLen(6)}, {randNameLen(10)},
		{randNameLen(15)}, {randNameLen(22)}, {randNameLen(8)}, {randNameLen(4)},
	}
	for _, n := range countProbeSizes(e.cfg.ChunkSize) {
		probes = append(probes, randNames(n))
	}
	return probes
}

// countProbeSizes picks a few multi-parameter chunk sizes to calibrate against,
// growing toward the real narrowing chunk size so any count-driven signal is
// observed at roughly the scale it will actually appear during narrowing. Very
// large chunk sizes are capped so calibration never builds an enormous request.
func countProbeSizes(chunk int) []int {
	if chunk < 2 {
		return nil
	}
	maxN := chunk
	if maxN > 128 {
		maxN = 128
	}
	seen := map[int]bool{}
	var out []int
	for _, s := range []int{4, 16, maxN} {
		if s < 2 || s > maxN || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// randNames returns n distinct random junk parameter names.
func randNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = randName()
	}
	return names
}

// processLevel tests every chunk in the current level concurrently. Chunks whose
// response deviates from the baseline are split in half (or recorded as a single
// candidate); chunks with no deviation are discarded. Chunks that error are
// re-queued unchanged so nothing is silently lost.
func (e *engine) processLevel(queue [][]string) (splits [][]string, singles []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup

	workers := e.cfg.Workers
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan []string)

	total := int32(len(queue))
	var done int32

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for chunk := range jobs {
				if e.ctx.Err() != nil {
					return
				}
				// The inner func lets `return` act like the old per-chunk
				// `continue` while still reaching the progress update below.
				func() {
					resp, vals, err := e.send(chunk)
					if err != nil || resp == nil || resp.RateLimited {
						mu.Lock()
						splits = append(splits, chunk) // inconclusive: retry later
						mu.Unlock()
						return
					}
					if anomaly.Compare(resp, e.factors, vals) == anomaly.None {
						return
					}
					mu.Lock()
					if len(chunk) == 1 {
						singles = append(singles, chunk[0])
					} else {
						a, b := splitHalf(chunk)
						splits = append(splits, a, b)
					}
					mu.Unlock()
				}()
				n := atomic.AddInt32(&done, 1)
				logx.Progress("%s Processing chunks: %d/%d ", logx.Paint(logx.Yellow, "[!]"), n, total)
			}
		}()
	}

	for _, chunk := range queue {
		if e.ctx.Err() != nil {
			break
		}
		jobs <- chunk
	}
	close(jobs)
	wg.Wait()
	return splits, singles
}

// verify re-tests each candidate individually to filter out flukes. A candidate
// is confirmed only if it triggers a consistent anomaly across two checks. Each
// confirmation records the detection reason and a confidence tier: reflection-
// only hits (and hits on static assets) are kept but flagged low-confidence,
// since those are the dominant false-positive source on SPA/CMS targets.
func (e *engine) verify(names []string) []finding.Finding {
	var confirmed []finding.Finding
	single := e.cfg.URL != "" && e.cfg.ImportFile == "" // verbose per-param output for single-URL runs
	for _, name := range names {
		if e.ctx.Err() != nil {
			break
		}
		r1, v1, err1 := e.send([]string{name})
		if err1 != nil || r1 == nil || r1.RateLimited {
			continue
		}
		reason1 := anomaly.Compare(r1, e.factors, v1)
		if reason1 == anomaly.None {
			continue
		}
		r2, v2, err2 := e.send([]string{name})
		if err2 != nil || r2 == nil || r2.RateLimited {
			continue
		}
		if anomaly.Compare(r2, e.factors, v2) == anomaly.None {
			continue
		}
		f := finding.Finding{
			Param:      name,
			Reason:     string(reason1),
			Confidence: finding.ForReason(string(reason1)),
		}
		if e.static {
			f.Confidence = finding.Low
			f.Note("static-asset")
		}
		confirmed = append(confirmed, f)
		if single {
			logx.Res("parameter detected: %s (%s, %s%s)", logx.Paint(logx.Bold, name), reason1, f.Confidence, noteSuffix(f.Notes))
		}
	}
	return confirmed
}

// noteSuffix renders any downgrade notes for the single-URL verbose line.
func noteSuffix(notes []string) string {
	if len(notes) == 0 {
		return ""
	}
	return "; " + strings.Join(notes, ", ")
}

// pageIsDynamic returns true if a junk request now deviates from the learned
// baseline, i.e. the page changes content between identical requests.
func (e *engine) pageIsDynamic() bool {
	for i := 0; i < 2; i++ {
		resp, vals, err := e.send([]string{randName()})
		if err != nil || resp == nil || resp.RateLimited {
			return false // can't determine; don't falsely abort
		}
		if anomaly.Compare(resp, e.factors, vals) != anomaly.None {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func chunkify(words []string, size int) [][]string {
	if size < 1 {
		size = 1
	}
	var chunks [][]string
	for i := 0; i < len(words); i += size {
		end := i + size
		if end > len(words) {
			end = len(words)
		}
		chunk := make([]string, end-i)
		copy(chunk, words[i:end])
		chunks = append(chunks, chunk)
	}
	return chunks
}

func splitHalf(chunk []string) ([]string, []string) {
	mid := len(chunk) / 2
	if mid == 0 {
		mid = 1
	}
	a := make([]string, mid)
	b := make([]string, len(chunk)-mid)
	copy(a, chunk[:mid])
	copy(b, chunk[mid:])
	return a, b
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

const valueCharset = "abcdefghijklmnopqrstuvwxyz0123456789"

// randValue returns a random reflection marker unlikely to occur naturally.
func randValue() string {
	b := make([]byte, 7)
	for i := range b {
		b[i] = valueCharset[rand.Intn(len(valueCharset))]
	}
	return "z" + string(b)
}

// randName returns an 8-char random junk parameter name.
func randName() string { return randNameLen(8) }

// randNameLen returns a random junk parameter name of the given length. Varying
// the length is essential for calibration: a reflective page echoes the name
// back, so only differently-sized junk reveals a length/word factor that would
// otherwise look stable and falsely confirm every real word.
func randNameLen(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	if n < 1 {
		n = 1
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

// heuristic extracts plausible parameter names from an HTML/JSON body (form
// input names, id attributes, and JSON keys) to test with priority.
var (
	reNameAttr = regexp.MustCompile(`(?i)\b(?:name|id)\s*=\s*["']([a-zA-Z0-9_\-]{1,40})["']`)
	reJSONKey  = regexp.MustCompile(`["']([a-zA-Z0-9_\-]{1,40})["']\s*:`)
)

func heuristic(body string) []string {
	if len(body) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(matches [][]string) {
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			name := m[1]
			if name == "" || seen[name] || frameworkKeys[name] {
				continue // skip blanks, dupes, and framework-internal keys
			}
			seen[name] = true
			out = append(out, name)
			if len(out) >= 60 { // cap priority list
				return
			}
		}
	}
	add(reNameAttr.FindAllStringSubmatch(body, -1))
	add(reJSONKey.FindAllStringSubmatch(body, -1))
	return out
}

// frameworkKeys are hydration/bootstrap keys that SPA frameworks embed in the
// page (e.g. Next.js __NEXT_DATA__). They look like JSON keys to the extractor
// but are never user-facing parameters, and a framework echoes them back for any
// input - so seeding them just manufactures false positives. We skip them.
var frameworkKeys = map[string]bool{
	"__NEXT_DATA__": true, "pageProps": true, "buildId": true, "isFallback": true,
	"appGip": true, "scriptLoader": true, "runtimeConfig": true, "nextExport": true,
	"autoExport": true, "dynamicIds": true, "customServer": true, "gssp": true,
	"gip": true, "gsp": true, "assetPrefix": true, "__N_SSG": true, "__N_SSP": true,
	"serverRuntimeConfig": true, "publicRuntimeConfig": true, "defaultLocale": true,
	"__NEXT_I18N__": true, "_nextI18Next": true, "__APOLLO_STATE__": true,
	"__INITIAL_STATE__": true, "__PRELOADED_STATE__": true, "__NUXT__": true,
}

// staticAssetExt is the set of file extensions that denote a static asset: a
// file whose bytes don't change with query parameters. A "parameter" confirmed
// on one of these is a platform/router artifact, not a real handler.
var staticAssetExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".ico": true, ".webp": true, ".bmp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".txt": true, ".xml": true, ".pdf": true, ".csv": true,
}

// isStaticAsset reports whether a URL's path ends in a known static-asset
// extension. It is deliberately conservative: dynamic extensions such as .aspx,
// .php, .jsp, .do, .action and .json are not treated as static.
func isStaticAsset(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	ext := strings.ToLower(path.Ext(u.Path))
	return staticAssetExt[ext]
}

// withoutURLParams drops names already in the target URL's query string.
func withoutURLParams(words []string, target string) []string {
	u, err := url.Parse(target)
	if err != nil || u.RawQuery == "" {
		return words
	}
	have := u.Query()
	out := make([]string, 0, len(words))
	for _, w := range words {
		if _, ok := have[w]; !ok {
			out = append(out, w)
		}
	}
	return out
}
