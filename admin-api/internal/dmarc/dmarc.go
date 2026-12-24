// Package dmarc parses DMARC aggregate reports.
package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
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

// Parse reads a report, transparently decompressing gzip and unpacking zip
// archives (the form several large reporters use). A zip may contain the XML
// report next to other files; the first entry that parses wins.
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

	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4 {
		return parseZip(data)
	}

	return parseXML(data)
}

func parseZip(data []byte) (*Report, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("unzip report: %w", err)
	}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".xml") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, 32<<20))
		rc.Close()
		if err != nil {
			continue
		}
		if rep, err := parseXML(raw); err == nil {
			return rep, nil
		}
	}
	return nil, errors.New("no DMARC report found in zip archive")
}

func parseXML(data []byte) (*Report, error) {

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
