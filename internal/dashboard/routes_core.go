package dashboard

// coreRoutes covers the live snapshot/run control plane, attestation,
// certificate, admin and demo-store endpoints. The order mirrors the original
// serveApp switch, including /api/certificate/generate sharing the issue
// handler and /api/certificate/download/<name> being a prefix match.
func coreRoutes() []appRoute {
	return []appRoute{
		// Unauthenticated identity endpoints (exempted in ServeHTTP): they
		// rate-limit themselves and return bearer sessions, never cookies.
		{path: "/api/auth/ldap", handler: (*Server).handleAuthLDAP},
		{path: "/api/auth/saml/start", handler: (*Server).handleAuthSAMLStart},
		{path: "/api/auth/saml/metadata", handler: (*Server).handleAuthSAMLMetadata},
		{path: "/api/auth/saml/acs", handler: (*Server).handleAuthSAMLACS},

		{path: "/ws", handler: (*Server).handleWebSocket},
		{path: "/api/me", handler: (*Server).handleMe},
		{path: "/api/snapshot", handler: (*Server).handleSnapshot},
		{path: "/api/run", handler: (*Server).handleRunAPI},
		{path: "/api/history", handler: (*Server).handleHistory},
		{path: "/api/run/start", handler: (*Server).handleStartRun},
		{path: "/api/run/stop", handler: (*Server).handleStopRun},

		{path: "/api/attestation", handler: (*Server).handleAttestationGet},
		{path: "/api/attestation/download", handler: (*Server).handleAttestationDownload},
		{path: "/api/attestation/verify", handler: (*Server).handleAttestationVerify},
		{path: "/api/attestation/verify-upload", handler: (*Server).handleAttestationVerifyUpload},

		{path: "/api/certificate/verify", handler: (*Server).handleCertificateVerify},
		{path: "/api/certificate/revoke", handler: (*Server).handleCertificateRevoke},
		{path: "/api/certificate/issue", handler: (*Server).handleCertificateIssue},
		{path: "/api/certificate/get", handler: (*Server).handleCertificateGet},
		{prefix: "/api/certificate/download/", handler: (*Server).handleCertificateDownload},
		{path: "/api/certificate/history", handler: (*Server).handleCertificateHistory},
		{path: "/api/certificate/generate", handler: (*Server).handleCertificateIssue},
		{path: "/api/certificate/status-list", handler: (*Server).handleCertificateStatusList},

		{path: "/api/fleet/status", handler: (*Server).handleFleetStatus},
		{path: "/api/fleet/audit", handler: (*Server).handleFleetAudit},
		{path: "/api/remediate", handler: (*Server).handleRemediate},

		{path: "/api/support/diagnose", handler: (*Server).handleSupportDiagnose},
		{path: "/api/support/bundle", handler: (*Server).handleSupportBundle},
		{path: "/api/support/watchdog", handler: (*Server).handleSupportWatchdog},

		{path: "/api/admin/status", handler: (*Server).handleAdminStatus},
		{path: "/api/admin/unlock", handler: (*Server).handleAdminUnlock},
		{path: "/api/admin/lock", handler: (*Server).handleAdminLock},
		{path: "/api/version", handler: (*Server).handleVersion},

		{path: "/api/demo-store/start", handler: (*Server).handleDemoStoreStart},
		{path: "/api/demo-store/stop", handler: (*Server).handleDemoStoreStop},
		{path: "/api/demo-store/status", handler: (*Server).handleDemoStoreStatus},

		{path: "/api/translog/sth", feature: "translog", handler: (*Server).handleTranslogSTH},
		{path: "/api/translog/entries", feature: "translog", handler: (*Server).handleTranslogEntries},
		{path: "/api/translog/inclusion", feature: "translog", handler: (*Server).handleTranslogInclusion},
		{path: "/api/translog/consistency", feature: "translog", handler: (*Server).handleTranslogConsistency},
		{path: "/api/translog/append", feature: "translog", handler: (*Server).handleTranslogAppend},
		{path: "/api/translog/anchor", feature: "translog", handler: (*Server).handleTranslogAnchor},
		{path: "/api/translog/verify-anchor", feature: "translog", handler: (*Server).handleTranslogVerifyAnchor},
		{path: "/api/translog/anchors", feature: "translog", handler: (*Server).handleTranslogAnchors},
		{path: "/api/translog/witness", feature: "translog", handler: (*Server).handleTranslogWitnessState},
		{path: "/api/translog/witness/cosign", feature: "translog", handler: (*Server).handleTranslogWitnessCosign},
		{path: "/api/translog/bundle", feature: "translog", handler: (*Server).handleTranslogBundle},
		{path: "/api/issuer", handler: (*Server).handleIssuerGet},
		{path: "/api/issuer/publish", handler: (*Server).handleIssuerPublish},
		{path: "/api/issuer/publish-own", handler: (*Server).handleIssuerPublishOwn},
		{path: "/api/issuer/rotate", handler: (*Server).handleIssuerRotate},
		{path: "/api/trust", handler: (*Server).handleTrustGet},
		{path: "/api/trust/import", handler: (*Server).handleTrustImport},
		{path: "/api/trust/sync", handler: (*Server).handleTrustSync},
		{path: "/api/posture", handler: (*Server).handlePosture},
		{path: "/api/emergency-stop", handler: (*Server).handleEmergencyStop},
		{path: "/api/circuit", handler: (*Server).handleCircuit},
		{path: "/api/quorum/list", feature: "quorum", handler: (*Server).handleQuorumList},
		{path: "/api/quorum/status", feature: "quorum", handler: (*Server).handleQuorumStatus},
		{path: "/api/quorum/request", feature: "quorum", handler: (*Server).handleQuorumRequest},
		{path: "/api/quorum/approve", feature: "quorum", handler: (*Server).handleQuorumApprove},
		{path: "/api/timeline", handler: (*Server).handleTimeline},
	}
}
