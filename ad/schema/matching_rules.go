package schema

// Active Directory extensible LDAP matching rule OIDs ([MS-ADTS] §3.1.1.3.4.4).
const (
	// MatchingRuleBitAnd is LDAP_MATCHING_RULE_BIT_AND.
	MatchingRuleBitAnd = "1.2.840.113556.1.4.803"
	// MatchingRuleBitOr is LDAP_MATCHING_RULE_BIT_OR.
	MatchingRuleBitOr = "1.2.840.113556.1.4.804"
	// MatchingRuleInChain is LDAP_MATCHING_RULE_IN_CHAIN (transitive link walk).
	MatchingRuleInChain = "1.2.840.113556.1.4.1941"
)
