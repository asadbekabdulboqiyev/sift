package dashboard

// scanRoutes registers the defensive and offensive scanner endpoints. Each
// handler performs its own method and origin checks; dispatch order is kept
// identical to the original serveApp switch.
func scanRoutes() []appRoute {
	return []appRoute{
		{path: "/api/owasp/scan", handler: (*Server).handleOWASPScan},
		{path: "/api/owasp/latest", handler: (*Server).handleOWASPLatest},

		{path: "/api/pentest/scan", handler: (*Server).handlePentestScan},
		{path: "/api/pentest/start", handler: (*Server).handlePentestStart},
		{path: "/api/pentest/status", handler: (*Server).handlePentestStatus},
		{path: "/api/adversary/start", handler: (*Server).handleAdversaryStart},
		{path: "/api/adversary/status", handler: (*Server).handleAdversaryStatus},
		{path: "/api/shield/status", feature: "shield", handler: (*Server).handleShieldStatus},
		{path: "/api/pentest/cancel", handler: (*Server).handlePentestCancel},
		{path: "/api/pentest/latest", handler: (*Server).handlePentestLatest},
		{path: "/api/evidence/gate", handler: (*Server).handleEvidenceGate},
		{path: "/api/evidence/gate/latest", handler: (*Server).handleEvidenceGateLatest},
		{path: "/api/evidence/gate/history", handler: (*Server).handleEvidenceGateHistory},
		{path: "/api/crawl/scan", handler: (*Server).handleCrawlScan},
		{path: "/api/fuzz/scan", handler: (*Server).handleFuzzScan},
		{path: "/api/subdomain/scan", handler: (*Server).handleSubdomainScan},
		{path: "/api/portscan", handler: (*Server).handlePortScan},
		{path: "/api/dirbust", handler: (*Server).handleDirBust},
		{path: "/api/sslscan", handler: (*Server).handleSSLScan},
		{path: "/api/jwt/scan", handler: (*Server).handleJWTScan},
		{path: "/api/graphql/scan", handler: (*Server).handleGraphQLScan},
		{path: "/api/websocket/scan", handler: (*Server).handleWebSocketScan},
		{path: "/api/templates/run", handler: (*Server).handleTemplatesRun},
	}
}
