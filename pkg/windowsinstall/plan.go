package windowsinstall

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/ldapcert"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

const (
	owner                  = "github.com/otuschhoff/adbind/windows-install/v1"
	installSchemaVersion   = 1
	maxServiceNameLen      = 64
	maxProvisioningTimeout = 30 * time.Second
	maxPrivateInputBytes   = 1 << 20
	maxExecutableBytes     = 64 << 20
)

// Result reports the outcome of preparing or applying an installation.
type Result struct {
	SchemaVersion int                    `json:"schema_version"`
	DryRun        bool                   `json:"dry_run"`
	Plan          *Plan                  `json:"plan,omitempty"`
	Status        *windowsservice.Status `json:"status,omitempty"`
}

// Options defines the explicit inputs and safety acknowledgements for installation.
type Options struct {
	Name, Config, Binary, Keytab, Principal string
	AcknowledgeAuthRaceRisk                 bool
	AcknowledgePasswordCacheRisk            bool
	Firewall, DryRun, RequireReady          bool
	Timeout                                 time.Duration
}

// Plan contains immutable, credential-free installation inputs prepared for application.
type Plan struct {
	SchemaVersion int                    `json:"schema_version"`
	Name          string                 `json:"name"`
	Paths         windowsplatform.Paths  `json:"paths"`
	Principal     keytabutil.Selection   `json:"identity"`
	Settings      config.WindowsSettings `json:"settings"`
	Firewall      bool                   `json:"firewall"`
	config        *config.Config
	files         []inputFile
}

type inputFile struct {
	path       string
	body       []byte
	executable bool
}

// Close clears sensitive input copies retained by the plan.
func (p *Plan) Close() {
	if p == nil {
		return
	}
	for _, file := range p.files {
		clear(file.body)
	}
	p.files = nil
}

// ValidateOptions checks installation identifiers, required inputs, and timeout bounds.
func ValidateOptions(opts Options) error {
	if opts.Name == "" || len(opts.Name) > maxServiceNameLen || opts.Name != "adbind" && !strings.HasPrefix(opts.Name, "adbind-") {
		return errors.New("service name must be adbind or a bounded adbind- instance")
	}
	for _, char := range opts.Name {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '-', char == '_':
		default:
			return errors.New("invalid service name")
		}
	}
	if opts.Config == "" || opts.Binary == "" {
		return errors.New("enable requires explicit --config and --binary")
	}
	if opts.Timeout < 0 || opts.Timeout > maxProvisioningTimeout {
		return errors.New("provisioning timeout must be at most 30 seconds; zero selects the default")
	}
	return nil
}

// Prepare reads bounded snapshots. It does not mutate the host or contact AD.
// The caller owns Close, including on a later inspection or installation error.
func Prepare(appLogger *logging.Logger, opts Options, paths windowsplatform.Paths, shortName string, readPrivate func(string, int64) ([]byte, error)) (_ *Plan, err error) {
	cfg, err := loadProvisioningConfig(appLogger, opts, readPrivate)
	if err != nil {
		return nil, err
	}
	source := opts.Keytab
	if source == "" {
		source = paths.Keytab
	}
	body, err := readPrivate(source, maxPrivateInputBytes)
	if err != nil {
		return nil, fmt.Errorf("read provisioning keytab: %w", err)
	}
	defer clear(body)
	if len(body) == 0 || len(body) > maxPrivateInputBytes {
		return nil, errors.New("provisioning keytab must be nonempty and at most 1 MiB")
	}
	kt := keytab.New()
	defer func() {
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
	}()
	if unmarshalKeytabErr := kt.Unmarshal(body); unmarshalKeytabErr != nil {
		return nil, errors.New("provisioning keytab is corrupt or unsupported")
	}
	if opts.Principal != "" {
		cfg.Kerberos.Principal = opts.Principal
	}
	cfg, selection, err := cfg.ResolveWindowsPrincipal(shortName, keytabutil.Metadata(kt))
	if err != nil {
		return nil, fmt.Errorf("select Windows machine principal: %w", err)
	}
	if err = setProvisioningPaths(cfg, paths, opts); err != nil {
		return nil, err
	}
	p := &Plan{
		SchemaVersion: installSchemaVersion, Name: opts.Name, Paths: paths, Principal: selection, Firewall: opts.Firewall,
		config: cfg,
	}
	defer func() {
		if err != nil {
			p.Close()
		}
	}()
	p.files = append(p.files, inputFile{path: paths.Keytab, body: bytes.Clone(body)})
	if err = p.stageInputs(opts.Binary, readPrivate); err != nil {
		return nil, err
	}
	return p, nil
}

func loadProvisioningConfig(appLogger *logging.Logger, opts Options, readPrivate func(string, int64) ([]byte, error)) (*config.Config, error) {
	if err := ValidateOptions(opts); err != nil {
		return nil, err
	}
	if readPrivate == nil {
		return nil, errors.New("private-input reader is required")
	}
	cfg, err := config.LoadConfigPlan(appLogger, opts.Config)
	if err != nil {
		return nil, fmt.Errorf("load installation configuration: %w", err)
	}
	if cfg.Profile() != config.WindowsProxyProfile || cfg.Kerberos == nil {
		return nil, errors.New("enable requires windows_proxy with a machine keytab")
	}
	if cfg.CredentialBackend() == "sspi" && (opts.Keytab != "" || opts.Principal != "") {
		return nil, errors.New("SSPI credentials do not accept --keytab or --principal")
	}
	if err = cfg.RequireCredentialBackend(); err != nil {
		return nil, fmt.Errorf("check installation credential backend: %w", err)
	}
	if cfg.LDAP.BindPassword != "" || cfg.LDAP.BindDN != "" {
		return nil, errors.New("managed service uses machine GSSAPI, not simple-bind credentials")
	}
	return cfg, nil
}

func setProvisioningPaths(cfg *config.Config, paths windowsplatform.Paths, opts Options) error {
	cfg.Kerberos.Keytab = paths.Keytab
	if cfg.Logging == nil {
		cfg.Logging = &config.LoggingConfig{}
	}
	cfg.Logging.File.Path = paths.LogFile
	settings, err := cfg.EffectiveWindowsSettings()
	if err != nil {
		return fmt.Errorf("resolve Windows installation settings: %w", err)
	}
	if err = settings.CheckRiskAcknowledgments(opts.AcknowledgeAuthRaceRisk, opts.AcknowledgePasswordCacheRisk); err != nil {
		return fmt.Errorf("check installation risk acknowledgments: %w", err)
	}
	return nil
}

func (p *Plan) stageInputs(binary string, readPrivate func(string, int64) ([]byte, error)) error {
	if err := p.stageExecutable(binary); err != nil {
		return err
	}
	if err := p.stageCertificateInputs(readPrivate); err != nil {
		return err
	}
	settings, err := p.config.EffectiveWindowsSettings()
	if err != nil {
		return fmt.Errorf("resolve staged Windows settings: %w", err)
	}
	p.Settings = settings
	return nil
}

func (p *Plan) stageExecutable(source string) error {
	executable, err := netutil.ReadRegularFile(source, maxExecutableBytes)
	if err != nil {
		return fmt.Errorf("read service executable: %w", err)
	}
	p.files = append(p.files, inputFile{path: filepath.Join(p.Paths.InstallDir, "adbind.exe"), body: executable, executable: true})
	image, err := pe.NewFile(bytes.NewReader(executable))
	if err != nil {
		return errors.New("service binary must be a Windows PE executable")
	}
	if image.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE == 0 || image.Characteristics&pe.IMAGE_FILE_DLL != 0 ||
		image.Section(".rsrc") == nil {
		return errors.New("service binary must include the Windows message resources and cannot be a DLL")
	}
	return nil
}

func (p *Plan) stageCertificateInputs(readPrivate func(string, int64) ([]byte, error)) error {
	cfg := p.config
	addInput := func(source *string, name string, private bool) error {
		if *source == "" {
			return nil
		}
		reader := netutil.ReadRegularFile
		if private {
			reader = readPrivate
		}
		data, readInputErr := reader(*source, maxPrivateInputBytes)
		if readInputErr != nil {
			return fmt.Errorf("read %s input: %w", name, readInputErr)
		}
		*source = filepath.Join(filepath.Dir(p.Paths.Keytab), name)
		p.files = append(p.files, inputFile{path: *source, body: data})
		return nil
	}
	for _, item := range []struct {
		path    *string
		name    string
		private bool
	}{
		{&cfg.LDAP.TLSCAFile, "ldap-ca.pem", false},
		{&cfg.Logging.Syslog.TLSCAFile, "syslog-ca.pem", false},
		{&cfg.Logging.Syslog.TLSCertificate, "syslog-client.pem", false},
		{&cfg.Logging.Syslog.TLSPrivateKey, "syslog-client.key", true},
	} {
		if addInputErr := addInput(item.path, item.name, item.private); addInputErr != nil {
			return addInputErr
		}
	}
	if cfg.Listeners == nil || cfg.Listeners.LDAP == nil {
		return nil
	}
	listener := cfg.Listeners.LDAP
	if err := addInput(&listener.TLSCertificate, "ldap-server.crt", false); err != nil {
		return err
	}
	if err := addInput(&listener.TLSPrivateKey, "ldap-server.key", true); err != nil {
		return err
	}
	return p.validateLDAPCertificate(listener.TLSCertificate, listener.TLSPrivateKey)
}

func (p *Plan) validateLDAPCertificate(certPath, keyPath string) error {
	if certPath == "" {
		return nil
	}
	var public, private []byte
	for _, file := range p.files {
		switch file.path {
		case certPath:
			public = file.body
		case keyPath:
			private = file.body
		}
	}
	if err := ldapcert.ValidatePEM(public, private, ldapcert.Options{
		CertificateFile: certPath, KeyFile: keyPath,
	}); err != nil {
		return fmt.Errorf("validate installation LDAP certificate: %w", err)
	}
	return nil
}

func (p *Plan) configInput() (inputFile, error) {
	body, err := yaml.Marshal(p.config)
	if err == nil {
		var node yaml.Node
		err = yaml.Unmarshal(body, &node)
		clear(body)
		if err == nil {
			omitUnset(&node)
			body, err = yaml.Marshal(&node)
		}
	}
	if err != nil || len(body) > 1<<20 {
		clear(body)
		return inputFile{}, errors.Join(errors.New("serialize bounded managed config"), err)
	}
	return inputFile{path: p.Paths.Config, body: body}, nil
}

func omitUnset(node *yaml.Node) {
	for _, child := range node.Content {
		omitUnset(child)
	}
	if node.Kind != yaml.MappingNode {
		return
	}
	var fields []*yaml.Node
	for i := 0; i < len(node.Content); i += 2 {
		value := node.Content[i+1]
		switch {
		case value.Tag == "!!null", value.Tag == "!!str" && value.Value == "", value.Kind == yaml.SequenceNode && len(value.Content) == 0:
			continue
		}
		fields = append(fields, node.Content[i], value)
	}
	node.Content = fields
}

func digest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
