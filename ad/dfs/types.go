package dfs

// Namespace represents a domain-based Active Directory DFS-N namespace
// (fTDfs for v1 or msDFS-Namespacev2 for v2).
type Namespace struct {
	DN              string   `json:"dn"`
	GUID            string   `json:"guid,omitempty"`
	Name            string   `json:"name"`
	Domain          string   `json:"domain,omitempty"`
	DFSPath         string   `json:"dfsPath,omitempty"`
	Version         int      `json:"version"`
	Comment         string   `json:"comment,omitempty"`
	TTLSeconds      uint32   `json:"ttlSeconds,omitempty"`
	RootTargets     []Target `json:"rootTargets,omitempty"`
	RootTargetPaths []string `json:"rootTargetPaths,omitempty"`
	Links           []Link   `json:"links,omitempty"`
}

// Link represents an Active Directory DFS v2 folder/link (msDFS-Linkv2).
type Link struct {
	DN          string   `json:"dn"`
	GUID        string   `json:"guid,omitempty"`
	Namespace   string   `json:"namespace"`
	LinkPath    string   `json:"linkPath"`
	DFSPath     string   `json:"dfsPath,omitempty"`
	Comment     string   `json:"comment,omitempty"`
	TTLSeconds  uint32   `json:"ttlSeconds,omitempty"`
	Targets     []Target `json:"targets,omitempty"`
	TargetPaths []string `json:"targetPaths,omitempty"`
}

// Target represents one UNC target entry decoded from msDFS-TargetListv2 or
// remoteServerName.
type Target struct {
	Path          string `json:"path"`
	Host          string `json:"host,omitempty"`
	Share         string `json:"share,omitempty"`
	SubPath       string `json:"subPath,omitempty"`
	State         string `json:"state,omitempty"`
	PriorityClass string `json:"priorityClass,omitempty"`
	PriorityRank  int    `json:"priorityRank,omitempty"`
}
