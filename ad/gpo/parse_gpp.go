package gpo

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	xmlBoolTrue = "1"
	hiveHKLM    = "HKLM"
	hiveHKCU    = "HKCU"

	// MaxGPPXMLBytes bounds the size of one Group Policy Preferences document.
	MaxGPPXMLBytes = 4 << 20
	// MaxGPPXMLElements bounds the number of XML elements in one document.
	MaxGPPXMLElements = 16384
	// MaxGPPXMLAttributes bounds the number of XML attributes in one document.
	MaxGPPXMLAttributes = 65536
)

type gppFilters struct {
	FilterGroup []gppFilterGroup `xml:"FilterGroup"`
}

type gppFilterGroup struct {
	Name string `xml:"name,attr"`
	Bool string `xml:"bool,attr"`
	Not  string `xml:"not,attr"`
}

func joinFilterGroups(filters gppFilters) string {
	switch len(filters.FilterGroup) {
	case 0:
		return ""
	case 1:
		return filters.FilterGroup[0].Name
	}
	groups := make([]string, 0, len(filters.FilterGroup))
	for _, fg := range filters.FilterGroup {
		if fg.Name != "" {
			groups = append(groups, fg.Name)
		}
	}
	return strings.Join(groups, ", ")
}

func unmarshalGPPXML(data []byte, dest any, kind string) error {
	if len(data) > MaxGPPXMLBytes {
		return fmt.Errorf("%w: %s XML exceeds %d-byte limit", ErrMalformed, kind, MaxGPPXMLBytes)
	}
	if tooManyGPPAttributes(data) {
		return fmt.Errorf("%w: %s XML exceeds structural limits", ErrMalformed, kind)
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	elements, attributes := 0, 0
	for {
		// Use RawToken during the structural budget check to avoid copying
		// CharData, Comment, and Directive byte slices before xml.Unmarshal
		// performs full tag-stack and entity validation below.
		token, err := decoder.RawToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("parse %s XML: %w", kind, err)
		}
		if start, ok := token.(xml.StartElement); ok {
			elements++
			attributes += len(start.Attr)
			if elements > MaxGPPXMLElements || attributes > MaxGPPXMLAttributes {
				return fmt.Errorf("%w: %s XML exceeds structural limits", ErrMalformed, kind)
			}
		}
	}
	if err := xml.Unmarshal(data, dest); err != nil {
		return fmt.Errorf("parse %s XML: %w", kind, err)
	}
	return nil
}

// Check attributes before Token allocates a complete start element.
//
//nolint:gocognit // The lexical scan must track XML quoting, directives, and comments.
func tooManyGPPAttributes(data []byte) bool {
	attributes := 0
	for i := 0; i < len(data); {
		if data[i] != '<' {
			i++
			continue
		}
		switch {
		case bytes.HasPrefix(data[i:], []byte("<!--")):
			end := bytes.Index(data[i+4:], []byte("-->"))
			if end < 0 {
				return false
			}
			i += 4 + end + 3
			continue
		case bytes.HasPrefix(data[i:], []byte("<![CDATA[")):
			end := bytes.Index(data[i+9:], []byte("]]>"))
			if end < 0 {
				return false
			}
			i += 9 + end + 3
			continue
		case bytes.HasPrefix(data[i:], []byte("<?")):
			end := bytes.Index(data[i+2:], []byte("?>"))
			if end < 0 {
				return false
			}
			i += 2 + end + 2
			continue
		}
		directive := i+1 < len(data) && data[i+1] == '!'
		endTag := i+1 < len(data) && data[i+1] == '/'
		var quote byte
		depth := 0
	tag:
		for i++; i < len(data); i++ {
			ch := data[i]
			if quote != 0 {
				if ch == quote {
					quote = 0
				}
				continue
			}
			switch ch {
			case '\'', '"':
				quote = ch
			case '[':
				if directive {
					depth++
				}
			case ']':
				if directive && depth > 0 {
					depth--
				}
			case '>':
				if depth == 0 {
					i++
					break tag
				}
			case '=':
				if !directive && !endTag {
					attributes++
					if attributes > MaxGPPXMLAttributes {
						return true
					}
				}
			}
		}
	}
	return false
}

type gppDrivesXML struct {
	XMLName xml.Name      `xml:"Drives"`
	Drives  []gppDriveXML `xml:"Drive"`
}

type gppDriveXML struct {
	Clsid      string             `xml:"clsid,attr"`
	Name       string             `xml:"name,attr"`
	Status     string             `xml:"status,attr"`
	Image      string             `xml:"image,attr"`
	Changed    string             `xml:"changed,attr"`
	UID        string             `xml:"uid,attr"`
	Disabled   string             `xml:"disabled,attr"`
	Properties gppDriveProperties `xml:"Properties"`
	Filters    gppFilters         `xml:"Filters"`
}

type gppDriveProperties struct {
	Action      string `xml:"action,attr"`
	ThisDrive   string `xml:"thisDrive,attr"`
	AllDrives   string `xml:"allDrives,attr"`
	Path        string `xml:"path,attr"`
	Label       string `xml:"label,attr"`
	Persistent  string `xml:"persistent,attr"`
	UseLetter   string `xml:"useLetter,attr"`
	Letter      string `xml:"letter,attr"`
	Hide        string `xml:"hide,attr"`
	HideAll     string `xml:"hideAll,attr"`
	StopOnError string `xml:"stopOnError,attr"`
}

// ParseDrivesXML decodes raw XML bytes from Drives.xml or DriveMaps.xml.
func ParseDrivesXML(data []byte, scope string) ([]DriveMap, error) {
	var root gppDrivesXML
	if err := unmarshalGPPXML(data, &root, "Drives"); err != nil {
		return nil, err
	}
	maps := make([]DriveMap, 0, len(root.Drives))
	for i := range root.Drives {
		drive := &root.Drives[i]
		letter := cmp.Or(drive.Properties.Letter, drive.Properties.ThisDrive)
		if letter != "" && !strings.HasSuffix(letter, ":") {
			letter += ":"
		}
		name := cmp.Or(drive.Properties.Label, drive.Name, letter, drive.Properties.Path)
		maps = append(maps, DriveMap{
			Name:        name,
			Letter:      letter,
			RemotePath:  drive.Properties.Path,
			Action:      drive.Properties.Action,
			Label:       drive.Properties.Label,
			Persistent:  drive.Properties.Persistent,
			UseLetter:   drive.Properties.UseLetter,
			Hide:        drive.Properties.Hide,
			Disabled:    drive.Disabled == xmlBoolTrue,
			Scope:       scope,
			FilterGroup: joinFilterGroups(drive.Filters),
		})
	}
	return maps, nil
}

type gppPrintersXML struct {
	XMLName        xml.Name              `xml:"Printers"`
	SharedPrinters []gppSharedPrinterXML `xml:"SharedPrinter"`
}

type gppSharedPrinterXML struct {
	Name       string                `xml:"name,attr"`
	Disabled   string                `xml:"disabled,attr"`
	Properties gppSharedPrinterProps `xml:"Properties"`
	Filters    gppFilters            `xml:"Filters"`
}

type gppSharedPrinterProps struct {
	Action      string `xml:"action,attr"`
	Comment     string `xml:"comment,attr"`
	Default     string `xml:"default,attr"`
	IPAddress   string `xml:"ipAddress,attr"`
	Path        string `xml:"path,attr"`
	PrinterName string `xml:"printerName,attr"`
}

// ParsePrintersXML decodes raw XML bytes from Printers.xml.
func ParsePrintersXML(data []byte, scope string) ([]Printer, error) {
	var root gppPrintersXML
	if err := unmarshalGPPXML(data, &root, "Printers"); err != nil {
		return nil, err
	}
	printers := make([]Printer, 0, len(root.SharedPrinters))
	for _, p := range root.SharedPrinters {
		printers = append(printers, Printer{
			Name:        cmp.Or(p.Name, p.Properties.PrinterName, p.Properties.Path),
			PrinterName: p.Properties.PrinterName,
			Path:        p.Properties.Path,
			Action:      p.Properties.Action,
			Default:     p.Properties.Default == xmlBoolTrue,
			Comment:     p.Properties.Comment,
			IPAddress:   p.Properties.IPAddress,
			Scope:       scope,
			Disabled:    p.Disabled == xmlBoolTrue,
			FilterGroup: joinFilterGroups(p.Filters),
		})
	}
	return printers, nil
}

type gppShortcutsXML struct {
	XMLName   xml.Name         `xml:"Shortcuts"`
	Shortcuts []gppShortcutXML `xml:"Shortcut"`
}

type gppShortcutXML struct {
	Name       string           `xml:"name,attr"`
	Disabled   string           `xml:"disabled,attr"`
	Properties gppShortcutProps `xml:"Properties"`
	Filters    gppFilters       `xml:"Filters"`
}

type gppShortcutProps struct {
	Action       string `xml:"action,attr"`
	Comment      string `xml:"comment,attr"`
	TargetPath   string `xml:"targetPath,attr"`
	ShortcutPath string `xml:"shortcutPath,attr"`
	Arguments    string `xml:"arguments,attr"`
	IconPath     string `xml:"iconPath,attr"`
}

// ParseShortcutsXML decodes raw XML bytes from Shortcuts.xml.
func ParseShortcutsXML(data []byte, scope string) ([]Shortcut, error) {
	var root gppShortcutsXML
	if err := unmarshalGPPXML(data, &root, "Shortcuts"); err != nil {
		return nil, err
	}
	shortcuts := make([]Shortcut, 0, len(root.Shortcuts))
	for _, sc := range root.Shortcuts {
		shortcuts = append(shortcuts, Shortcut{
			Name:         sc.Name,
			TargetPath:   sc.Properties.TargetPath,
			ShortcutPath: sc.Properties.ShortcutPath,
			Arguments:    sc.Properties.Arguments,
			Action:       sc.Properties.Action,
			IconPath:     sc.Properties.IconPath,
			Scope:        scope,
			Disabled:     sc.Disabled == xmlBoolTrue,
			FilterGroup:  joinFilterGroups(sc.Filters),
		})
	}
	return shortcuts, nil
}

type gppRegistryXML struct {
	XMLName  xml.Name          `xml:"RegistrySettings"`
	Settings []gppRegistryItem `xml:"Registry"`
}

type gppRegistryItem struct {
	Name       string           `xml:"name,attr"`
	Disabled   string           `xml:"disabled,attr"`
	Properties gppRegistryProps `xml:"Properties"`
	Filters    gppFilters       `xml:"Filters"`
}

type gppRegistryProps struct {
	Action    string `xml:"action,attr"`
	Hive      string `xml:"hive,attr"`
	Key       string `xml:"key,attr"`
	ValueName string `xml:"name,attr"`
	Type      string `xml:"type,attr"`
	Value     string `xml:"value,attr"`
}

// ParseRegistryXML decodes raw XML bytes from Registry.xml.
func ParseRegistryXML(data []byte, scope string) ([]RegistrySetting, error) {
	var root gppRegistryXML
	if err := unmarshalGPPXML(data, &root, "Registry"); err != nil {
		return nil, err
	}
	settings := make([]RegistrySetting, 0, len(root.Settings))
	for _, item := range root.Settings {
		hive := item.Properties.Hive
		if hive == "" {
			hive = defaultHiveForScope(scope)
		}
		settings = append(settings, RegistrySetting{
			Key:         item.Properties.Key,
			ValueName:   item.Properties.ValueName,
			ValueData:   item.Properties.Value,
			Type:        item.Properties.Type,
			Hive:        hive,
			Action:      item.Properties.Action,
			Scope:       scope,
			Disabled:    item.Disabled == xmlBoolTrue,
			FilterGroup: joinFilterGroups(item.Filters),
		})
	}
	return settings, nil
}

type gppEnvVarsXML struct {
	XMLName xml.Name       `xml:"EnvironmentVariables"`
	Vars    []gppEnvVarXML `xml:"EnvironmentVariable"`
}

type gppEnvVarXML struct {
	Name       string         `xml:"name,attr"`
	Disabled   string         `xml:"disabled,attr"`
	Properties gppEnvVarProps `xml:"Properties"`
	Filters    gppFilters     `xml:"Filters"`
}

type gppEnvVarProps struct {
	Action string `xml:"action,attr"`
	Name   string `xml:"name,attr"`
	Value  string `xml:"value,attr"`
	User   string `xml:"user,attr"`
}

// ParseEnvironmentVarsXML decodes raw XML bytes from EnvironmentVariables.xml.
func ParseEnvironmentVarsXML(data []byte, scope string) ([]EnvVar, error) {
	var root gppEnvVarsXML
	if err := unmarshalGPPXML(data, &root, "EnvironmentVariables"); err != nil {
		return nil, err
	}
	vars := make([]EnvVar, 0, len(root.Vars))
	for _, v := range root.Vars {
		vars = append(vars, EnvVar{
			Name:        cmp.Or(v.Properties.Name, v.Name),
			Value:       v.Properties.Value,
			Action:      v.Properties.Action,
			User:        v.Properties.User,
			Scope:       scope,
			Disabled:    v.Disabled == xmlBoolTrue,
			FilterGroup: joinFilterGroups(v.Filters),
		})
	}
	return vars, nil
}

type gppTasksXML struct {
	XMLName xml.Name     `xml:"ScheduledTasks"`
	Tasks   []gppTaskXML `xml:"Task"`
	TasksV2 []gppTaskXML `xml:"TaskV2"`
}

type gppTaskXML struct {
	Name       string       `xml:"name,attr"`
	Disabled   string       `xml:"disabled,attr"`
	Properties gppTaskProps `xml:"Properties"`
	Filters    gppFilters   `xml:"Filters"`
}

type gppTaskProps struct {
	Action  string `xml:"action,attr"`
	Name    string `xml:"name,attr"`
	AppName string `xml:"appName,attr"`
	Args    string `xml:"args,attr"`
	RunAs   string `xml:"runAs,attr"`
}

// ParseScheduledTasksXML decodes raw XML bytes from ScheduledTasks.xml.
func ParseScheduledTasksXML(data []byte, scope string) ([]ScheduledTask, error) {
	var root gppTasksXML
	if err := unmarshalGPPXML(data, &root, "ScheduledTasks"); err != nil {
		return nil, err
	}
	tasks := make([]ScheduledTask, 0, len(root.Tasks)+len(root.TasksV2))
	for _, group := range [2][]gppTaskXML{root.Tasks, root.TasksV2} {
		for _, t := range group {
			tasks = append(tasks, ScheduledTask{
				Name:        cmp.Or(t.Name, t.Properties.Name),
				Action:      t.Properties.Action,
				AppName:     t.Properties.AppName,
				Arguments:   t.Properties.Args,
				RunAs:       t.Properties.RunAs,
				Scope:       scope,
				Disabled:    t.Disabled == xmlBoolTrue,
				FilterGroup: joinFilterGroups(t.Filters),
			})
		}
	}
	return tasks, nil
}

type gppGroupsXML struct {
	XMLName xml.Name      `xml:"Groups"`
	Groups  []gppGroupXML `xml:"Group"`
	Users   []gppGroupXML `xml:"User"`
}

type gppGroupXML struct {
	Name       string        `xml:"name,attr"`
	Disabled   string        `xml:"disabled,attr"`
	Properties gppGroupProps `xml:"Properties"`
	Filters    gppFilters    `xml:"Filters"`
}

type gppGroupProps struct {
	Action    string          `xml:"action,attr"`
	GroupName string          `xml:"groupName,attr"`
	UserName  string          `xml:"userName,attr"`
	NewName   string          `xml:"newName,attr"`
	Members   gppGroupMembers `xml:"Members"`
}

type gppGroupMembers struct {
	Members []gppGroupMember `xml:"Member"`
}

type gppGroupMember struct {
	Name   string `xml:"name,attr"`
	Action string `xml:"action,attr"`
}

// ParseLocalUsersGroupsXML decodes raw XML bytes from Groups.xml.
func ParseLocalUsersGroupsXML(data []byte, scope string) ([]LocalGroup, error) {
	var root gppGroupsXML
	if err := unmarshalGPPXML(data, &root, "LocalUsersGroups"); err != nil {
		return nil, err
	}
	items := make([]LocalGroup, 0, len(root.Groups)+len(root.Users))
	for _, list := range [2][]gppGroupXML{root.Groups, root.Users} {
		for _, g := range list {
			items = append(items, toLocalGroup(g, scope))
		}
	}
	return items, nil
}

func toLocalGroup(g gppGroupXML, scope string) LocalGroup {
	memberNames := make([]string, 0, len(g.Properties.Members.Members))
	for _, m := range g.Properties.Members.Members {
		if m.Name != "" {
			memberNames = append(memberNames, m.Name)
		}
	}
	return LocalGroup{
		Name:        cmp.Or(g.Name, g.Properties.GroupName, g.Properties.UserName),
		GroupName:   g.Properties.GroupName,
		UserName:    g.Properties.UserName,
		Action:      g.Properties.Action,
		Members:     strings.Join(memberNames, ", "),
		Scope:       scope,
		Disabled:    g.Disabled == xmlBoolTrue,
		FilterGroup: joinFilterGroups(g.Filters),
	}
}

func defaultHiveForScope(scope string) string {
	if scope == ScopeComputer {
		return hiveHKLM
	}
	return hiveHKCU
}
