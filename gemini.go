package goaway

// GeminiResponse maps a rejection to a Gemini status or immediate closure.
// A zero status with closeConnection false means the request can proceed.
func (d Decision) GeminiResponse() (status int, retrySeconds int64, closeConnection bool) {
	switch d.Reason {
	case MissingScan:
		return 44, d.RetryAfter(), false
	case StaticBlock, ExploitScan, MalformedRequest:
		return 0, 0, true
	case ExploitRequest:
		return 59, 0, false
	default:
		return 0, 0, false
	}
}

// ObserveGeminiStatus records a status after an allowed Gemini request.
// Only status 51 contributes to detection.
func (g *Guard) ObserveGeminiStatus(req Request, status int) {
	if status == 51 {
		req.Protocol = Gemini
		g.ObserveMissing(req)
	}
}
