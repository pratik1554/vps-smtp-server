// Package dmarc parses DMARC aggregate reports.
package dmarc

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"time"
)

// Report is the metadata of an aggregate report.
type Report struct {
	OrgName   string
	ReportID  string
	DateBegin time.Time
	DateEnd   time.Time
	Records   int
}

type feedback struct {
	XMLName        xml.Name `xml:"feedback"`
	ReportMetadata struct {
		OrgName   string `xml:"org_name"`
		ReportID  string `xml:"report_id"`
		DateRange struct {
			Begin int64 `xml:"begin"`
			End   int64 `xml:"end"`
		} `xml:"date_range"`
	} `xml:"report_metadata"`
	Records []struct{} `xml:"record"`
}

// Parse reads a report, transparently decompressing gzip. Reports that arrive
// as zip archives are not supported and are reported as an error.
func Parse(data []byte) (*Report, error) {
	if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("gunzip report: %w", err)
		}
		defer reader.Close()
		data, err = io.ReadAll(io.LimitReader(reader, 32<<20))
		if err != nil {
			return nil, fmt.Errorf("gunzip report: %w", err)
		}
	}

	var fb feedback
	if err := xml.Unmarshal(data, &fb); err != nil {
		return nil, fmt.Errorf("parse report: %w", err)
	}
	if fb.ReportMetadata.OrgName == "" && fb.ReportMetadata.ReportID == "" {
		return nil, errors.New("not a dmarc aggregate report")
	}

	return &Report{
		OrgName:   fb.ReportMetadata.OrgName,
		ReportID:  fb.ReportMetadata.ReportID,
		DateBegin: time.Unix(fb.ReportMetadata.DateRange.Begin, 0).UTC(),
		DateEnd:   time.Unix(fb.ReportMetadata.DateRange.End, 0).UTC(),
		Records:   len(fb.Records),
	}, nil
}
