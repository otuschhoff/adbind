package servicelog

import (
	"encoding/xml"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/logging"
)

const maxRenderBytes = 512 << 10

func decodeEventXML(data []byte, expectedSource string) (logging.Event, error) {
	var e logging.Event
	if len(data) > maxRenderBytes*2 {
		return e, fmt.Errorf("%w: Event Log XML exceeds render cap", ErrLimit)
	}
	var rendered struct {
		System struct {
			Provider struct {
				Name string `xml:"Name,attr"`
			} `xml:"Provider"`
			ID uint32 `xml:"EventID"`
		} `xml:"System"`
		Data struct {
			Values []string `xml:"Data"`
		} `xml:"EventData"`
	}
	if err := xml.Unmarshal(data, &rendered); err != nil {
		return e, fmt.Errorf("%w: Event Log XML: %w", ErrCorrupt, err)
	}
	if rendered.System.Provider.Name != expectedSource || len(rendered.Data.Values) != 1 {
		return e, fmt.Errorf("%w: unexpected Event Log source or insertion count", ErrCorrupt)
	}
	e, err := decode([]byte(rendered.Data.Values[0]))
	if err != nil {
		return e, err
	}
	if e.ID != rendered.System.ID {
		return e, fmt.Errorf("%w: Event Log insertion ID disagrees with native ID", ErrCorrupt)
	}
	return e, nil
}
