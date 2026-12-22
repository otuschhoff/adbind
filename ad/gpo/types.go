package gpo

import "context"

// GPO flags values stored in the LDAP flags attribute ([MS-GPOL] §2.2.2).
const (
	FlagsEnabled          uint32 = 0
	FlagsUserDisabled     uint32 = 1
	FlagsComputerDisabled uint32 = 2
	FlagsAllDisabled      uint32 = 3
)

// gPLink option bitmask values ([MS-GPOL] §2.2.2).
const (
	LinkOptionDisabled uint32 = 1
	LinkOptionEnforced uint32 = 2
)

// gPOptions bitmask values on domain/OU/site containers ([MS-GPOL] §2.2.2).
const (
	OptionsBlockInheritance uint32 = 1
)

// Scope labels used for parsed SYSVOL policy files and settings.
const (
	ScopeRoot     = "Root"
	ScopeComputer = "Computer"
	ScopeUser     = "User"
)

// GPO represents an Active Directory groupPolicyContainer object in LDAP.
type GPO struct {
	DN                string      `json:"dn"`
	GUID              string      `json:"guid"`
	DisplayName       string      `json:"displayName"`
	FileSysPath       string      `json:"fileSysPath,omitempty"`
	Flags             uint32      `json:"flags"`
	Status            string      `json:"status"`
	VersionNumber     uint32      `json:"versionNumber"`
	UserVersion       uint16      `json:"userVersion"`
	ComputerVersion   uint16      `json:"computerVersion"`
	MachineExtensions []Extension `json:"machineExtensions,omitempty"`
	UserExtensions    []Extension `json:"userExtensions,omitempty"`
	WQLFilter         string      `json:"wqlFilter,omitempty"`
	WhenCreated       string      `json:"whenCreated,omitempty"`
	WhenChanged       string      `json:"whenChanged,omitempty"`
}

// Extension identifies a Group Policy Client-Side Extension (CSE) GUID.
type Extension struct {
	GUID string `json:"guid"`
	Name string `json:"name"`
}

// Link represents one entry in an Active Directory gPLink attribute.
type Link struct {
	DN       string `json:"dn"`
	GUID     string `json:"guid"`
	Enabled  bool   `json:"enabled"`
	Enforced bool   `json:"enforced"`
	Options  uint32 `json:"options"`
	Order    int    `json:"order"`
}

// DirEntry describes one entry returned by [FileStore.ReadDir].
type DirEntry struct {
	Name  string
	IsDir bool
}

// FileStore reads SYSVOL policy files for a GPO (for example backed by SMB,
// [FSStore], or a Git snapshot).
type FileStore interface {
	ReadDir(ctx context.Context, path string) ([]DirEntry, error)
	ReadFile(ctx context.Context, path string) ([]byte, error)
}

// BoundedDirectoryReader lets FetchSYSVOL avoid loading an entire directory.
// ReadDirLimit takes a positive limit and returns at most that many entries;
// their order is unspecified.
type BoundedDirectoryReader interface {
	ReadDirLimit(ctx context.Context, path string, limit int) ([]DirEntry, error)
}

// MutableFileStore extends [FileStore] with write and delete operations for
// modifying SYSVOL policy files (such as GPT.INI, Registry.pol, or GPP XML).
type MutableFileStore interface {
	FileStore
	WriteFile(ctx context.Context, path string, data []byte) error
	Remove(ctx context.Context, path string) error
}

// DriveMap represents a Group Policy Preferences Drive Map entry ([MS-GPDMD]).
type DriveMap struct {
	Name        string `json:"name"`
	Letter      string `json:"letter"`
	RemotePath  string `json:"remotePath"`
	Action      string `json:"action"`
	Label       string `json:"label"`
	Persistent  string `json:"persistent"`
	UseLetter   string `json:"useLetter"`
	Hide        string `json:"hide"`
	Disabled    bool   `json:"disabled"`
	Scope       string `json:"scope"`
	FilterGroup string `json:"filterGroup,omitempty"`
}

// Printer represents a Group Policy Preferences Shared Printer entry.
type Printer struct {
	Name        string `json:"name"`
	PrinterName string `json:"printerName"`
	Path        string `json:"path"`
	Action      string `json:"action"`
	Default     bool   `json:"default"`
	Comment     string `json:"comment,omitempty"`
	IPAddress   string `json:"ipAddress,omitempty"`
	Scope       string `json:"scope"`
	Disabled    bool   `json:"disabled"`
	FilterGroup string `json:"filterGroup,omitempty"`
}

// Shortcut represents a Group Policy Preferences Shortcut entry.
type Shortcut struct {
	Name         string `json:"name"`
	TargetPath   string `json:"targetPath"`
	ShortcutPath string `json:"shortcutPath"`
	Arguments    string `json:"arguments,omitempty"`
	Action       string `json:"action"`
	IconPath     string `json:"iconPath,omitempty"`
	Scope        string `json:"scope"`
	Disabled     bool   `json:"disabled"`
	FilterGroup  string `json:"filterGroup,omitempty"`
}

// RegistrySetting represents a registry policy entry from either Registry.pol
// ([MS-GPREG]) or Group Policy Preferences Registry.xml.
type RegistrySetting struct {
	Key         string `json:"key"`
	ValueName   string `json:"valueName"`
	ValueData   string `json:"valueData"`
	Type        string `json:"type"`
	Hive        string `json:"hive,omitempty"`
	Action      string `json:"action"`
	Scope       string `json:"scope"`
	Disabled    bool   `json:"disabled"`
	FilterGroup string `json:"filterGroup,omitempty"`
}

// EnvVar represents a Group Policy Preferences Environment Variable entry.
type EnvVar struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	Action      string `json:"action"`
	User        string `json:"user,omitempty"`
	Scope       string `json:"scope"`
	Disabled    bool   `json:"disabled"`
	FilterGroup string `json:"filterGroup,omitempty"`
}

// ScheduledTask represents a Group Policy Preferences Scheduled Task entry.
type ScheduledTask struct {
	Name        string `json:"name"`
	Action      string `json:"action"`
	AppName     string `json:"appName"`
	Arguments   string `json:"arguments,omitempty"`
	RunAs       string `json:"runAs,omitempty"`
	Scope       string `json:"scope"`
	Disabled    bool   `json:"disabled"`
	FilterGroup string `json:"filterGroup,omitempty"`
}

// LocalGroup represents a Group Policy Preferences Local Users & Groups entry.
type LocalGroup struct {
	Name        string `json:"name"`
	GroupName   string `json:"groupName"`
	UserName    string `json:"userName,omitempty"`
	Action      string `json:"action"`
	Members     string `json:"members,omitempty"`
	Scope       string `json:"scope"`
	Disabled    bool   `json:"disabled"`
	FilterGroup string `json:"filterGroup,omitempty"`
}

// SecuritySetting represents one key/value entry parsed from GptTmpl.inf.
type SecuritySetting struct {
	Section     string `json:"section"`
	Key         string `json:"key"`
	Value       string `json:"value"`
	Description string `json:"description,omitempty"`
}

// ScriptSetting represents one logon/logoff/startup/shutdown entry from scripts.ini.
type ScriptSetting struct {
	Type       string `json:"type"`
	CmdLine    string `json:"cmdLine"`
	Parameters string `json:"parameters,omitempty"`
	Scope      string `json:"scope"`
}

// FolderRedirection represents one entry parsed from fdeploy.ini.
type FolderRedirection struct {
	Folder     string `json:"folder"`
	TargetPath string `json:"targetPath"`
	Scope      string `json:"scope"`
}

// CoreEngine represents the parsed [General] metadata from GPT.INI.
type CoreEngine struct {
	Version        string `json:"version"`
	DisplayName    string `json:"displayName,omitempty"`
	GPCFileSysPath string `json:"gpcFileSysPath,omitempty"`
	Flags          string `json:"flags,omitempty"`
}

// GenericItem represents a fallback categorized GPO preference item.
type GenericItem struct {
	Category    string `json:"category"`
	Name        string `json:"name"`
	Target      string `json:"target"`
	Action      string `json:"action"`
	Scope       string `json:"scope"`
	Disabled    bool   `json:"disabled"`
	FilterGroup string `json:"filterGroup,omitempty"`
}

// PolicyFile describes one raw file fetched from a GPO's SYSVOL folder.
type PolicyFile struct {
	Path      string     `json:"path"`
	Scope     string     `json:"scope"`
	Extension string     `json:"extension"`
	Format    string     `json:"format,omitempty"`
	Content   string     `json:"content,omitempty"`
	RawXML    string     `json:"rawXml,omitempty"`
	DriveMaps []DriveMap `json:"driveMaps,omitempty"`
}

// File format labels used in [PolicyFile.Format].
const (
	FormatText   = "Text"
	FormatINI    = "INI"
	FormatPOL    = "POL"
	FormatINF    = "INF"
	FormatBinary = "Binary"
	FormatXML    = "XML"
)

// SYSVOLDetails holds all parsed settings and raw files for one GPO's SYSVOL folder.
type SYSVOLDetails struct {
	GPOGUID            string              `json:"gpoGuid"`
	Domain             string              `json:"domain"`
	CoreEngine         *CoreEngine         `json:"coreEngine,omitempty"`
	DriveMaps          []DriveMap          `json:"driveMaps,omitempty"`
	Printers           []Printer           `json:"printers,omitempty"`
	Shortcuts          []Shortcut          `json:"shortcuts,omitempty"`
	RegistrySettings   []RegistrySetting   `json:"registrySettings,omitempty"`
	EnvironmentVars    []EnvVar            `json:"environmentVars,omitempty"`
	ScheduledTasks     []ScheduledTask     `json:"scheduledTasks,omitempty"`
	LocalUsersGroups   []LocalGroup        `json:"localUsersGroups,omitempty"`
	SecuritySettings   []SecuritySetting   `json:"securitySettings,omitempty"`
	Scripts            []ScriptSetting     `json:"scripts,omitempty"`
	FolderRedirections []FolderRedirection `json:"folderRedirections,omitempty"`
	GenericItems       []GenericItem       `json:"genericItems,omitempty"`
	Files              []PolicyFile        `json:"files"`
	Warnings           []string            `json:"warnings,omitempty"`
	Truncated          bool                `json:"truncated,omitempty"`
	Error              string              `json:"error,omitempty"`
}
