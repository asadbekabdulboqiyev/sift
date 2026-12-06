package dashboard

// insightsRoutes registers the insights/advisory endpoints and the 360-degree
// audit job API (including its SSE stream). Order is preserved from serveApp.
func insightsRoutes() []appRoute {
	return []appRoute{
		{path: "/api/insights/xray/capabilities", handler: (*Server).handleInsightsXRayCapabilities},
		{path: "/api/insights/twin/fit", handler: (*Server).handleInsightsTwinFit},
		{path: "/api/insights/twin/simulate", handler: (*Server).handleInsightsTwinSimulate},
		{path: "/api/insights/twin/compare", handler: (*Server).handleInsightsTwinCompare},
		{path: "/api/insights/twin/sensitivity", handler: (*Server).handleInsightsTwinSensitivity},
		{path: "/api/insights/twin/backtest", handler: (*Server).handleInsightsTwinBacktest},
		{path: "/api/insights/resources/assess", handler: (*Server).handleInsightsResourceAssessment},
		{path: "/api/insights/xray/correlate", handler: (*Server).handleInsightsXRayCorrelate},
		{path: "/api/insights/bounty/validate", handler: (*Server).handleInsightsBountyValidate},
		{path: "/api/insights/bounty/verify-upload", handler: (*Server).handleInsightsBountyVerifyUpload},
		{path: "/api/insights/bounty/status", handler: (*Server).handleInsightsBountyStatus},
		{path: "/api/insights/url-check", handler: (*Server).handleInsightsURLCheck},
		{path: "/api/insights/url-check/sign", handler: (*Server).handleInsightsURLCheckSign},
		{path: "/api/insights/url-check/verify", handler: (*Server).handleInsightsURLCheckVerify},
		{path: "/api/insights/url-check/verdict", handler: (*Server).handleInsightsURLCheckVerdictGet},
		{path: "/api/insights/url-check/history", handler: (*Server).handleInsightsURLCheckHistory},
		{path: "/api/insights/system-check", handler: (*Server).handleInsightsSystemCheck},

		{path: "/api/audit-360", handler: (*Server).handleAudit360Start},
		{path: "/api/audit-360/status", handler: (*Server).handleAudit360Status},
		{path: "/api/audit-360/stream", handler: (*Server).handleAudit360Stream},
		{path: "/api/audit-360/download", handler: (*Server).handleAudit360Download},
		{path: "/api/audit-360/verify", handler: (*Server).handleAudit360Verify},
		{path: "/api/audit-360/revoke", handler: (*Server).handleAudit360Revoke},
		{path: "/api/audit-360/by-certificate", handler: (*Server).handleAudit360ByCertificate},
	}
}
