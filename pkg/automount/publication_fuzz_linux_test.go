//go:build linux

package automount

import "testing"

func FuzzPublicationDecoding(f *testing.F) {
	for _, seed := range []string{
		`{"Manifest":{"Version":1},"Checksum":[]}`,
		`{"Version":1,"Version":2}`,
		`{"Journal":{"Stage":{"Path":"/etc/systemd/system/.adbind-automount-stage-evil"}}}`,
		`{"Manifest":null}`,
		"1 0 0:1 / / rw - ext4 /dev/root rw\n",
		"source /srv/team nfs rw,x-systemd.automount 0 0\n",
		`source /srv/team\040space nfs rw`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > MaxValueBytes {
			return
		}
		var manifest manifestDocument
		if strictJSON([]byte(input), &manifest) == nil {
			_ = validateManifest(t.Context(), manifest.Manifest)
			_, _ = digest(manifest.Manifest)
		}
		var journal journalDocument
		if strictJSON([]byte(input), &journal) == nil {
			_ = validateManifest(t.Context(), journal.Journal.Old)
			_ = validatePendingManifest(t.Context(), journal.Journal.New, true)
		}
		_, _ = parseMountInfo(t.Context(), []byte(input))
		_, _ = parseFstab(t.Context(), []byte(input))
	})
}
